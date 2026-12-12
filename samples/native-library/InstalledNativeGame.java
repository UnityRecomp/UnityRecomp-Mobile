package dev.unityrecomp.mobile.nativelibrary;

import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import java.io.IOException;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** Local Android installation metadata. The Steam App ID is a catalog association. */
public final class InstalledNativeGame {
    public static final int APP_ID = 3168600;
    public static final String PACKAGE = "dev.unityrecomp.mobile.unityprobe";
    public static final String ACTIVITY = "com.unity3d.player.UnityPlayerActivity";

    // Public signing certificate and APK directory entries from known UnityRecomp builds.
    private static final byte[] CERTIFICATE = decodeHex(
            "816505ca9db5816b34a3a26100f7c0bb34d1e9517cc641a71e0a5905b176bc53");
    private static final String METADATA = "assets/bin/Data/Managed/Metadata/global-metadata.dat";
    private static final String ARM64 = "lib/arm64-v8a/";

    public enum Status { ABSENT, UNRECOGNIZED, UNAVAILABLE, INSTALLED }

    public static final class Entry {
        public final Status status;
        public final long versionCode;
        public final String versionName;
        public final long lastUpdateTime;
        private final Intent launch;

        private Entry(Status status, PackageInfo installed, Intent launch) {
            this.status = status;
            this.versionCode = installed == null ? 0 : installed.getLongVersionCode();
            this.versionName = installed == null ? null : installed.versionName;
            this.lastUpdateTime = installed == null ? 0 : installed.lastUpdateTime;
            this.launch = launch;
        }

        public Intent launchIntent() {
            return launch == null ? null : new Intent(launch);
        }
    }

    private InstalledNativeGame() {}

    public static Entry read(PackageManager packages) {
        return read(packages, PACKAGE, ACTIVITY, true);
    }

    static Entry readFixture(PackageManager packages, String name, String activity) {
        return read(packages, name, activity, false);
    }

    private static Entry read(PackageManager packages, String name, String activity, boolean verifyBuild) {
        try {
            PackageInfo info = packages.getPackageInfo(name, 0);
            if (verifyBuild) {
                if (!packages.hasSigningCertificate(name, CERTIFICATE, PackageManager.CERT_INPUT_SHA256)) {
                    return new Entry(Status.UNRECOGNIZED, info, null);
                }
                try (ZipFile apk = new ZipFile(info.applicationInfo.publicSourceDir)) {
                    if (!matches(apk.getEntry(METADATA), 19797240, 0xab1e182bL)
                            || !matches(apk.getEntry(ARM64 + "libGameAssemblyPE.so"), 82336768, 0x178080ddL)
                            || apk.getEntry(ARM64 + "libil2cpp.so") == null) {
                        return new Entry(Status.UNRECOGNIZED, info, null);
                    }
                }
            }
            ComponentName expected = new ComponentName(name, activity);
            Intent launch = packages.getLaunchIntentForPackage(name);
            if (launch == null || !expected.equals(launch.getComponent())) {
                launch = null;
            }
            return new Entry(Status.INSTALLED, info, launch);
        } catch (PackageManager.NameNotFoundException e) {
            return new Entry(Status.ABSENT, null, null);
        } catch (IOException | SecurityException e) {
            return new Entry(Status.UNAVAILABLE, null, null);
        }
    }

    private static boolean matches(ZipEntry entry, long size, long crc) {
        return entry != null && entry.getSize() == size && entry.getCrc() == crc;
    }

    private static byte[] decodeHex(String value) {
        byte[] result = new byte[value.length() / 2];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) Integer.parseInt(value.substring(2 * i, 2 * i + 2), 16);
        }
        return result;
    }
}
