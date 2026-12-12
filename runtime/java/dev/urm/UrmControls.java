package dev.urm;

import android.app.Activity;
import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PorterDuff;
import android.graphics.PorterDuffColorFilter;
import android.graphics.RectF;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.SeekBar;
import android.widget.TextView;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.util.Map;
import java.util.TreeMap;

/** Draws the touch controls over the game (runtime/urmrt/urm_touchmouse.cpp) and shows the mobile settings. The view
 *  itself takes no touches: they reach the player. */
public final class UrmControls extends View {
    private static final String[] LABELS = {"HANDS", "USE", "F", "SNEAK", "\u2630", "\u2699", "MIC", "SAB", "E", "1", "2", "3", "4"};
    /** assets/urm/hud/NAME.png; a button without one is drawn as a circle with its label. */
    private static final String[] ICONS = {"maos", "au_use", null, "andar_lento", "au_close", "au_gear", "microfone", "au_sabotage", "au_kill"};
    private static final int GEAR = 5;
    private static UrmControls view;
    private static FrameLayout panel;
    private static final int ON = 0xFF0E6F86, OFF = 0xFF1B2A34, CYAN = 0xFF38D6F2;
    private final Bitmap[] icons = new Bitmap[ICONS.length];
    private Bitmap base, knob;
    private final RectF rect = new RectF();
    private final PorterDuffColorFilter lit = new PorterDuffColorFilter(0x6038D6F2, PorterDuff.Mode.SRC_ATOP);
    private volatile float[] state = {0, 1};
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);

    private UrmControls(Activity activity) {
        super(activity);
        setClickable(false);
        setFocusable(false);
        paint.setTextAlign(Paint.Align.CENTER);
        for (int i = 0; i < ICONS.length; i++) if (ICONS[i] != null) icons[i] = picture(ICONS[i]);
        Bitmap stick = picture("joystick");
        if (stick != null) {  // one picture: cut the knob out and close the hole it leaves in the base
            int n = Math.min(stick.getWidth(), stick.getHeight());
            float x = stick.getWidth() / 2f, y = stick.getHeight() / 2f, kr = n * 0.206f;
            int d = (int) Math.ceil(kr * 2);
            knob = Bitmap.createBitmap(d, d, Bitmap.Config.ARGB_8888);
            Canvas k = new Canvas(knob);
            Path hole = new Path();
            hole.addCircle(d / 2f, d / 2f, kr, Path.Direction.CW);
            k.clipPath(hole);
            k.drawBitmap(stick, d / 2f - x, d / 2f - y, paint);
            int fill = stick.getPixel((int) x, (int) (y + n * 0.27f));
            base = stick.copy(Bitmap.Config.ARGB_8888, true);
            Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
            p.setColor(fill);
            p.setXfermode(new android.graphics.PorterDuffXfermode(PorterDuff.Mode.SRC));
            new Canvas(base).drawCircle(x, y, n * 0.235f, p);
        }
    }

    private Bitmap picture(String name) {
        try (java.io.InputStream in = getContext().getAssets().open("urm/hud/" + name + ".png")) {
            return BitmapFactory.decodeStream(in);
        } catch (java.io.IOException e) {
            return null;
        }
    }

    private void picture(Canvas c, Bitmap b, float x, float y, float r, boolean on, float alpha) {
        if (on) r *= 0.92f;
        float k = 2 * r / Math.max(b.getWidth(), b.getHeight()), w = b.getWidth() * k / 2, h = b.getHeight() * k / 2;
        rect.set(x - w, y - h, x + w, y + h);
        paint.setColor(Color.argb(Math.round(255 * alpha), 255, 255, 255));
        paint.setFilterBitmap(true);
        paint.setColorFilter(on ? lit : null);
        c.drawBitmap(b, null, rect, paint);
        paint.setColorFilter(null);
    }

    /** Any thread. {gameplay, opacity, stick x, y, r, knob x, knob y, touched, then per button x, y, r, pressed}. */
    public static void update(final Activity activity, final float[] values) {
        activity.runOnUiThread(new Runnable() {
            @Override public void run() {
                if (view == null || view.getContext() != activity) {
                    view = new UrmControls(activity);
                    activity.addContentView(view, new ViewGroup.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
                }
                view.state = values;
                view.invalidate();
            }
        });
    }

    private int color(int argb, float alpha) {
        return Color.argb(Math.round(Color.alpha(argb) * alpha), Color.red(argb), Color.green(argb), Color.blue(argb));
    }

    private void circle(Canvas c, float x, float y, float r, boolean on, float alpha) {
        paint.setStyle(Paint.Style.FILL);
        paint.setColor(color(on ? 0xA00E6F86 : 0xA01B2A34, alpha));
        c.drawCircle(x, y, r, paint);
        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeWidth(Math.max(2f, getHeight() * 0.004f));
        paint.setColor(color(CYAN, alpha));
        c.drawCircle(x, y, r, paint);
    }

    @Override protected void onDraw(Canvas c) {
        float[] s = state;
        if (s.length < 8) return;
        boolean game = s[0] != 0;
        float w = getWidth(), h = getHeight(), r = s[4] * h, alpha = s[1];
        if (game && s[7] != 0) {  // V22: the stick shows only while a finger moves the player, where it went down
            float a = s[7] != 0 ? alpha : alpha * 0.7f, kx = s[2] * w + s[5] * r, ky = s[3] * h + s[6] * r;
            if (base != null) picture(c, base, s[2] * w, s[3] * h, r, false, a);
            else circle(c, s[2] * w, s[3] * h, r, false, a);
            if (knob != null) picture(c, knob, kx, ky, r * 0.42f, s[7] != 0, a);
            else circle(c, kx, ky, r * 0.42f, s[7] != 0, a);
        }
        for (int i = 8, b = 0; i + 3 < s.length; i += 4, b++) {
            if (!game && b != GEAR) continue;
            float x = s[i] * w, y = s[i + 1] * h, br = s[i + 2] * h;
            if (br <= 0) continue;
            if (b < icons.length && icons[b] != null) {
                picture(c, icons[b], x, y, br, s[i + 3] != 0, alpha);
                continue;
            }
            circle(c, x, y, br, s[i + 3] != 0, alpha);
            String text = b < LABELS.length ? LABELS[b] : "";
            paint.setStyle(Paint.Style.FILL);
            paint.setColor(color(0xF0FFFFFF, alpha));
            paint.setTextSize(text.length() > 2 ? br * 0.5f : br * 0.8f);
            c.drawText(text, x, y - (paint.ascent() + paint.descent()) / 2, paint);
        }
    }

    // ---- settings ------------------------------------------------------------------------------------------------
    private static File file(Activity a) { return new File(a.getExternalFilesDir(null), "urm_settings.txt"); }

    private static Map<String, Integer> load(Activity a) {
        Map<String, Integer> m = new TreeMap<>();
        try (BufferedReader r = new BufferedReader(new FileReader(file(a)))) {
            for (String l; (l = r.readLine()) != null; ) {
                int e = l.indexOf('=');
                if (e > 0) try { m.put(l.substring(0, e), Integer.parseInt(l.substring(e + 1).trim())); } catch (NumberFormatException ignored) { }
            }
        } catch (java.io.IOException ignored) { }
        return m;
    }

    private static void save(Activity a, Map<String, Integer> m) {
        try (FileWriter w = new FileWriter(file(a))) {
            for (Map.Entry<String, Integer> e : m.entrySet()) w.write(e.getKey() + "=" + e.getValue() + "\n");
        } catch (java.io.IOException ignored) { }
    }

    private static int get(Map<String, Integer> m, String k, int d) { return m.containsKey(k) ? m.get(k) : d; }

    // ---- look of the settings: black panel, white outlines, green outline on what is chosen ----------------------
    private static final int GREEN = 0xFF1EE01E, GREY = 0xFF5A5A5A;

    private static TextView label(Context c, String t) {
        TextView v = new TextView(c);
        v.setText(t);
        v.setTextSize(15);
        v.setTextColor(Color.WHITE);
        return v;
    }

    /** A bold title: a section ("Gráficos") or the name of a group of options ("Qualidade"). */
    private static TextView header(Context c, String t, float size, int top) {
        TextView v = label(c, t);
        v.setTextSize(size);
        v.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        v.setPadding(0, top, 0, 8);
        return v;
    }

    /** A row of buttons, one of them chosen. Returns the choice, kept up to date. */
    private static int[] choice(Context c, LinearLayout box, String title, String[] items, int selected) {
        box.addView(header(c, title, 16, 22));
        LinearLayout row = new LinearLayout(c);
        final int[] value = {selected};
        final TextView[] all = new TextView[items.length];
        for (int i = 0; i < items.length; i++) {
            final int n = i;
            TextView t = button(c, items[i], new OnClickListener() {
                @Override public void onClick(View v) {
                    value[0] = n;
                    for (int k = 0; k < all.length; k++) look(all[k], k == n);
                }
            });
            look(t, i == selected);
            all[i] = t;
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1);
            lp.setMargins(8, 0, 8, 0);
            row.addView(t, lp);
        }
        box.addView(row);
        return value;
    }

    private static GradientDrawable shape(int fill, int line, int width) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(20);
        d.setStroke(width, line);
        return d;
    }

    /** An option: white outline, green when chosen. */
    private static void look(TextView t, boolean on) {
        t.setBackground(shape(Color.BLACK, on ? GREEN : Color.WHITE, 6));
    }

    /** A tab: white outline when open, grey when not. */
    private static void tabLook(TextView t, boolean on) {
        t.setBackground(shape(Color.BLACK, on ? Color.WHITE : GREY, 6));
        t.setTextColor(on ? Color.WHITE : 0xFFDDDDDD);
    }

    private static LinearLayout column(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    private static TextView button(Context c, String text, OnClickListener l) {
        TextView t = new TextView(c);
        t.setText(text);
        t.setTextSize(16);
        t.setTextColor(Color.WHITE);
        t.setGravity(Gravity.CENTER);
        t.setPadding(16, 22, 16, 22);
        look(t, false);
        t.setOnClickListener(l);
        return t;
    }

    /** Name and value on the left, a white bar on the right. */
    private static SeekBar bar(Context c, LinearLayout box, final String title, final int min, int max, int value) {
        value = Math.max(min, Math.min(max, value));
        LinearLayout row = new LinearLayout(c);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, 18, 0, 0);
        final TextView t = label(c, title + ": " + value + "%");
        t.setTextSize(17);
        row.addView(t, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 2));
        SeekBar s = new SeekBar(c);
        s.setPadding(36, 24, 36, 24);
        s.setProgressTintList(ColorStateList.valueOf(Color.WHITE));
        s.setProgressBackgroundTintList(ColorStateList.valueOf(Color.WHITE));
        s.setThumbTintList(ColorStateList.valueOf(Color.WHITE));
        s.setMax(max - min);
        s.setProgress(value - min);
        s.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(SeekBar b, int p, boolean u) { t.setText(title + ": " + (p + min) + "%"); }
            @Override public void onStartTrackingTouch(SeekBar b) { }
            @Override public void onStopTrackingTouch(SeekBar b) { }
        });
        row.addView(s, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 3));
        box.addView(row);
        return s;
    }

    /** Any thread: shows the mobile settings, as a view of the game's own window (a dialog's window is drawn and touched
     *  at different places under full screen on some phones). */
    public static void settings(final Activity a) {
        a.runOnUiThread(new Runnable() {
            @Override public void run() {
                if (panel != null && panel.getContext() == a && panel.getParent() != null) return;
                final Map<String, Integer> m = load(a);
                final FrameLayout back = new FrameLayout(a);
                panel = back;
                back.setBackgroundColor(0xA0000000);
                back.setClickable(true);  // the game gets no touches while the settings are up
                LinearLayout box = column(a);
                box.setPadding(44, 30, 44, 30);
                // tabs side by side on top, the page of the chosen one below
                LinearLayout tabs = new LinearLayout(a);
                tabs.setGravity(Gravity.CENTER_HORIZONTAL);
                box.addView(tabs);
                FrameLayout pages = new FrameLayout(a);
                box.addView(pages);
                final LinearLayout graphics = column(a), controls = column(a);
                pages.addView(graphics);
                pages.addView(controls);
                controls.setVisibility(View.INVISIBLE);  // not GONE: the panel keeps the size of the larger page
                final LinearLayout[] page = {graphics, controls};
                final TextView[] tab = new TextView[2];
                String[] tabNames = {"Gr\u00e1ficos", "Controles"};
                for (int i = 0; i < 2; i++) {
                    final int n = i;
                    tab[i] = button(a, tabNames[i], new OnClickListener() {
                        @Override public void onClick(View v) {
                            for (int k = 0; k < 2; k++) {
                                tabLook(tab[k], k == n);
                                page[k].setVisibility(k == n ? View.VISIBLE : View.INVISIBLE);
                            }
                        }
                    });
                    tab[i].setTextSize(20);
                    tabLook(tab[i], i == 0);
                    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1);
                    lp.setMargins(60, 0, 60, 0);
                    tabs.addView(tab[i], lp);
                }
                graphics.addView(header(a, "Gr\u00e1ficos", 24, 20));
                controls.addView(header(a, "Controles", 24, 20));
                final int[] rates = {30, 45, 60, 90, 120};
                String[] names = new String[rates.length];
                int sel = 2;
                for (int i = 0; i < rates.length; i++) {
                    names[i] = String.valueOf(rates[i]);
                    if (rates[i] == get(m, "fps", 60)) sel = i;
                }
                final int[] quality = choice(a, graphics, "Qualidade", new String[] {"Baixo", "M\u00e9dio", "Alto", "Ultra"},
                        Math.max(0, Math.min(3, get(m, "quality", 2))));
                final int[] textures = choice(a, graphics, "Texturas", new String[] {"Completas", "Leves (menos mem\u00f3ria)"},
                        get(m, "textures", 0) != 0 ? 1 : 0);
                final int[] fps = choice(a, graphics, "Limite de FPS", names, sel);
                controls.addView(header(a, "C\u00e2mera", 16, 22));
                final SeekBar look = bar(a, controls, "Sensibilidade", 20, 800, get(m, "look", 100));
                controls.addView(header(a, "Bot\u00f5es na tela", 16, 30));
                final SeekBar size = bar(a, controls, "Tamanho", 60, 150, get(m, "size", 100));
                final SeekBar alpha = bar(a, controls, "Opacidade", 15, 100, get(m, "alpha", 100));
                // the two actions, one under the other, centred
                LinearLayout end = column(a);
                end.setGravity(Gravity.CENTER_HORIZONTAL);
                end.setPadding(0, 30, 0, 0);
                TextView ok = button(a, "Aplicar", new OnClickListener() {
                    @Override public void onClick(View v) {
                        m.put("quality", quality[0]);
                        m.put("textures", textures[0]);
                        m.put("fps", rates[fps[0]]);
                        m.put("look", look.getProgress() + 20);
                        m.put("size", size.getProgress() + 60);
                        m.put("alpha", alpha.getProgress() + 15);
                        save(a, m);
                        close(back);
                    }
                });
                TextView cancel = button(a, "Voltar", new OnClickListener() {
                    @Override public void onClick(View v) { close(back); }
                });
                int w = a.getWindow().getDecorView().getWidth(), panelW = Math.max(600, w * 6 / 10);
                for (TextView t : new TextView[] {ok, cancel}) {
                    t.setTextSize(22);
                    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(panelW * 45 / 100, ViewGroup.LayoutParams.WRAP_CONTENT);
                    lp.setMargins(0, 10, 0, 10);
                    end.addView(t, lp);
                }
                box.addView(end);
                ScrollView scroll = new ScrollView(a);
                scroll.setBackground(shape(Color.BLACK, Color.WHITE, 6));
                scroll.addView(box);
                back.addView(scroll, new FrameLayout.LayoutParams(panelW, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER));
                a.addContentView(back, new ViewGroup.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
            }
        });
    }

    private static void close(View v) {
        if (v.getParent() != null) ((ViewGroup) v.getParent()).removeView(v);
        panel = null;
    }
}
