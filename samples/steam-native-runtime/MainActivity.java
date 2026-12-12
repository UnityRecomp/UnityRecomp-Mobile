package dev.unityrecomp.mobile.steamprobe;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.ScrollView;
import android.widget.TextView;

public final class MainActivity extends Activity {
    private static native String runProbe();

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        TextView output = new TextView(this);
        int padding = Math.round(16 * getResources().getDisplayMetrics().density);
        output.setPadding(padding, padding, padding, padding);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(output);
        setContentView(scroll);
        String report;
        try {
            System.loadLibrary("urm_steam_probe");
            report = runProbe();
        } catch (UnsatisfiedLinkError failure) {
            report = "TEST probe_jni_load FAIL\nLOADER " + failure.getMessage();
        }
        output.setText(report);
        for (String line : report.split("\n")) Log.i("URMSteamProbe", line);
        Log.i("URMSteamProbe", "END");
    }
}
