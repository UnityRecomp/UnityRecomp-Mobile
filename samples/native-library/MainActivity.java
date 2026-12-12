package dev.unityrecomp.mobile.nativelibrary;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.text.DateFormat;
import java.util.Date;

public final class MainActivity extends Activity {
    static final String FIXTURE = "dev.unityrecomp.mobile.nativefixture";
    private static final int INK = Color.rgb(235, 243, 251);
    private static final int MUTED = Color.rgb(169, 189, 205);
    private static final int ACCENT = Color.rgb(129, 231, 189);

    private final BroadcastReceiver packageChanges = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent event) {
            if (Intent.ACTION_PACKAGE_REMOVED.equals(event.getAction())
                    && event.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return;
            refresh();
        }
    };

    private GameCard game;
    private GameCard fixture;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().setStatusBarColor(Color.rgb(12, 19, 28));
        getWindow().setNavigationBarColor(Color.rgb(12, 19, 28));
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(Color.rgb(12, 19, 28));
        scroll.setFillViewport(true);
        LinearLayout page = column();
        page.setPadding(dp(22), dp(32), dp(22), dp(24));
        page.addView(text("Biblioteca nativa", 30, INK, true));
        game = card(page, "Among Us 3D", "Steam AppID " + InstalledNativeGame.APP_ID);
        page.addView(text("Integração Steamworks pendente", 14, MUTED, false));
        if (BuildConfig.TEST_FIXTURE) fixture = card(page, "Aplicativo de teste", null);
        scroll.addView(page);
        setContentView(scroll);
    }

    @Override protected void onStart() {
        super.onStart();
        IntentFilter filter = new IntentFilter();
        filter.addAction(Intent.ACTION_PACKAGE_ADDED);
        filter.addAction(Intent.ACTION_PACKAGE_REMOVED);
        filter.addAction(Intent.ACTION_PACKAGE_REPLACED);
        filter.addAction(Intent.ACTION_PACKAGE_CHANGED);
        filter.addDataScheme("package");
        filter.addDataSchemeSpecificPart(InstalledNativeGame.PACKAGE, android.os.PatternMatcher.PATTERN_LITERAL);
        if (BuildConfig.TEST_FIXTURE) {
            filter.addDataSchemeSpecificPart(FIXTURE, android.os.PatternMatcher.PATTERN_LITERAL);
        }
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(packageChanges, filter, Context.RECEIVER_EXPORTED);
        } else {
            registerReceiver(packageChanges, filter);
        }
    }

    @Override protected void onResume() {
        super.onResume();
        refresh();
    }

    @Override protected void onStop() {
        unregisterReceiver(packageChanges);
        super.onStop();
    }

    private void refresh() {
        game.render(InstalledNativeGame.read(getPackageManager()));
        if (fixture != null) fixture.render(InstalledNativeGame.readFixture(
                getPackageManager(), FIXTURE, FIXTURE + ".MainActivity"));
    }

    private void launch(boolean isFixture) {
        InstalledNativeGame.Entry current = isFixture
                ? InstalledNativeGame.readFixture(getPackageManager(), FIXTURE, FIXTURE + ".MainActivity")
                : InstalledNativeGame.read(getPackageManager());
        Intent intent = current.launchIntent();
        if (intent != null) {
            try {
                startActivity(intent);
                return;
            } catch (ActivityNotFoundException | SecurityException ignored) {
                // The package can disappear or change between resolution and launch.
            }
        }
        refresh();
        Toast.makeText(this, "Activity indisponível", Toast.LENGTH_SHORT).show();
    }

    private GameCard card(LinearLayout page, String title, String subtitle) {
        LinearLayout card = column();
        GradientDrawable background = new GradientDrawable();
        background.setColor(Color.rgb(22, 34, 47));
        background.setCornerRadius(dp(18));
        background.setStroke(dp(1), Color.rgb(42, 61, 77));
        card.setBackground(background);
        card.setPadding(dp(18), dp(17), dp(18), dp(14));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        params.setMargins(0, dp(16), 0, dp(14));
        page.addView(card, params);
        card.addView(text(title, 22, INK, true));
        if (subtitle != null) card.addView(text(subtitle, 13, MUTED, false));
        TextView status = text("", 16, ACCENT, true);
        status.setPadding(0, dp(17), 0, dp(4));
        card.addView(status);
        TextView detail = text("", 13, MUTED, false);
        card.addView(detail);
        Button button = new Button(this);
        button.setAllCaps(false);
        button.setText(subtitle == null ? "Abrir teste" : "Abrir versão Android");
        button.setTextColor(Color.rgb(12, 34, 27));
        button.setBackgroundTintList(ColorStateList.valueOf(ACCENT));
        button.setMinimumHeight(dp(48));
        button.setOnClickListener(view -> launch(subtitle == null));
        LinearLayout.LayoutParams buttonParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        buttonParams.topMargin = dp(12);
        card.addView(button, buttonParams);
        return new GameCard(status, detail, button, subtitle != null);
    }

    private final class GameCard {
        private final TextView status;
        private final TextView detail;
        private final Button button;
        private final boolean game;

        GameCard(TextView status, TextView detail, Button button, boolean game) {
            this.status = status;
            this.detail = detail;
            this.button = button;
            this.game = game;
        }

        void render(InstalledNativeGame.Entry entry) {
            String message;
            switch (entry.status) {
                case INSTALLED:
                    message = game ? "Versão ARM64 nativa instalada" : "Aplicativo de teste instalado";
                    break;
                case UNRECOGNIZED:
                    message = "Build instalada sem identificação";
                    break;
                case UNAVAILABLE:
                    message = "Identificação indisponível";
                    break;
                default:
                    message = "Aplicativo ausente";
            }
            status.setText(message);
            status.setTextColor(entry.status == InstalledNativeGame.Status.INSTALLED ? ACCENT : MUTED);
            String version = entry.versionName == null ? String.valueOf(entry.versionCode) : entry.versionName;
            detail.setText(entry.lastUpdateTime == 0 ? "" :
                    "Versão " + version + " · Atualizado em " +
                            DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
                                    .format(new Date(entry.lastUpdateTime)));
            detail.setVisibility(entry.lastUpdateTime == 0 ? TextView.GONE : TextView.VISIBLE);
            boolean canOpen = entry.launchIntent() != null;
            button.setEnabled(canOpen);
            button.setAlpha(canOpen ? 1f : 0.44f);
        }
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private TextView text(String value, int size, int color, boolean bold) {
        TextView text = new TextView(this);
        text.setText(value);
        text.setTextSize(size);
        text.setTextColor(color);
        text.setTypeface(Typeface.create("sans-serif", bold ? Typeface.BOLD : Typeface.NORMAL));
        return text;
    }
}
