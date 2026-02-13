import sys
import uuid
import shutil
import subprocess
import json
from pathlib import Path

def run_ps(cmd: str) -> str:
    p = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd],
        capture_output=True,
        text=True
    )
    if p.returncode != 0:
        raise SystemExit((p.stderr or p.stdout or "").strip() or f"PowerShell failed with code {p.returncode}")
    return (p.stdout or "").strip()

def autodetect_base_policy_id() -> str:
    ps = r"""
    $j = CiTool --list-policies -json | ConvertFrom-Json
    $p = $j.Policies |
      Where-Object { $_.IsEnforced -eq "True" -and $_.PolicyID -and $_.BasePolicyID -and ($_.PolicyID -eq $_.BasePolicyID) } |
      Select-Object -First 1
    if (-not $p) { "" } else { $p.PolicyID }
    """
    return run_ps(ps).strip("{} \r\n\t")

def main():
    if len(sys.argv) < 3:
        raise SystemExit("Usage: python gen_wdac_supp_deny_hash.py <path_to_file> <output_dir> [base_policy_id]")

    src = Path(sys.argv[1]).resolve()
    out_dir = Path(sys.argv[2]).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    if not src.exists():
        raise SystemExit(f"File not found: {src}")

    base_policy_id = sys.argv[3].strip("{} \r\n\t") if len(sys.argv) >= 4 else ""
    if not base_policy_id:
        base_policy_id = autodetect_base_policy_id()

    if not base_policy_id:
        raise SystemExit(
            "Could create base policy."
        )

    ext = src.suffix.lower()
    is_driver = (ext == ".sys")

    policy_guid = str(uuid.uuid4()).upper()
    xml_path = out_dir / f"{policy_guid}.xml"
    cip_path = out_dir / f"{policy_guid}.cip"

    work_dir = out_dir / f"_wdac_one_{policy_guid}"
    work_dir.mkdir(parents=True, exist_ok=True)

    dst = work_dir / src.name
    shutil.copy2(src, dst)

    user_pes = "" if is_driver else "-UserPEs"
    noscript = "-NoScript" if is_driver else ""
    opt10 = 'Set-RuleOption -FilePath $Xml -Option 10 | Out-Null' if is_driver else ""
    remove_audit = 'Set-RuleOption -FilePath $Xml -Option 3 -Delete | Out-Null'

    safe_name = f"DenyHash_{src.stem}".replace('"', '').replace("'", "")

    ps = rf"""
    $ScanDir = "{str(work_dir)}"
    $Xml = "{str(xml_path)}"
    $Cip = "{str(cip_path)}"
    $BaseId = "{base_policy_id}"

    New-CIPolicy -FilePath $Xml -ScanPath $ScanDir -Level Hash -Deny -MultiplePolicyFormat {user_pes} {noscript} | Out-Null
    {opt10}
    {remove_audit}

    Set-CIPolicyIdInfo -FilePath $Xml -PolicyName "{safe_name}" -SupplementsBasePolicyID $BaseId -ResetPolicyID | Out-Null

    ConvertFrom-CIPolicy -XmlFilePath $Xml -BinaryFilePath $Cip | Out-Null
    """
    run_ps(ps)

    print(str(xml_path))
    print(str(cip_path))

if __name__ == "__main__":
    main()