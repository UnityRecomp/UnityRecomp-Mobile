from infra import ROOT,SDK,extract_one
print(extract_one(ROOT/"downloads","commandlinetools-win-8092744_latest.zip",
                  SDK/"cmdline-tools/latest","cmdline-tools/","bin/sdkmanager.bat"))
