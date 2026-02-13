# General
Use this script to generate a WDAC rule that will deny any driver from loading.
**WARNING:** Before attempting this, be warned that this may trigger BSOD, if the driver starts in BOOT phase. For example (I will take arbitrary a Crodwstrike driver):
```
C:\Windows\System32>sc qc CSFirmwareAnalysis
[SC] QueryServiceConfig SUCCESS

SERVICE_NAME: CSFirmwareAnalysis
        TYPE               : 1  KERNEL_DRIVER
        START_TYPE         : 0   BOOT_START
        ERROR_CONTROL      : 1   NORMAL
        BINARY_PATH_NAME   : \SystemRoot\system32\DRIVERS\CSFirmwareAnalysis.sys
        LOAD_ORDER_GROUP   : Boot Bus Extender
        TAG                : 6
        DISPLAY_NAME       : CrowdStrike Firmware Analysis Service
        DEPENDENCIES       :
        SERVICE_START_NAME :
```

This driver, if blocked from loading, will trigger infinite BSOD.
However, there is also a workaround (as always). Lock the user-mode agent with AppLocker, WDAC or any other technique (you are a hacker, you can come up with something nice, I trust you), then escalate to Trusted Installer and just delete the driver services. Usually, it works.

# Usage
For a SYS file (a driver), use this:
```
python .\gen_wdac_deny.py {path_to_driver_file} C:\Temp
```

For example, to block a Crowdstrike driver (arbitrary chosed a vendor :D):
```
python .\gen_wdac_deny.py C:\Windows\System32\drivers\CSDeviceControl.sys C:\Temp
```

This will generate in `C:\Temp` two new files:
- `XML` - a readable WDAC rule
- `CIP` - a normal WDAC rule

To apply this rule, execute the following (in an administrative session):
```
CiTool --update-policy {path to generated CIP file}
```

## User Mode Usage
To block an user-mode program, you can use the same script, with an EXE file, for example, we will randomly choose Crowdstrike Falcon executable:
```
python .\gen_wdac_deny_driver.py "C:\Program Files\CrowdStrike\CSFalconService.exe" C:\Temp
```
This will generate the same 2 files. We can apply CIP policy, the reboot the device.

# Warning
If the technique won't work, the oranization requires signed WDAC policies (probably).

# Disclaimer
`TODO: Insert cringe hackerish disclaimer inside README.`