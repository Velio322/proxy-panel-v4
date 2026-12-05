package io.sable.probe;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Native Android Sable Dark Utilitarian Console UI for sable-probe diagnostics.
 */
public final class MainActivity extends Activity {

    private static final int COL_BG = Color.parseColor("#07080C");
    private static final int COL_CARD = Color.parseColor("#11141C");
    private static final int COL_ELEVATED = Color.parseColor("#181C27");
    private static final int COL_BORDER = Color.parseColor("#232938");
    private static final int COL_ACCENT = Color.parseColor("#19CC95");
    private static final int COL_ACCENT_TEXT = Color.parseColor("#051812");
    private static final int COL_WARN = Color.parseColor("#F59E0B");
    private static final int COL_ERR = Color.parseColor("#EF4444");
    private static final int COL_CYAN = Color.parseColor("#38BDF8");
    private static final int COL_TEXT = Color.parseColor("#E8ECF4");
    private static final int COL_MUTED = Color.parseColor("#8B95A7");

    private static final String PREFS_NAME = "sable_probe_prefs";

    private Handler mainHandler;
    private ExecutorService runExecutor;
    private volatile boolean isRunning = false;

    private TextView networkBannerView;
    private LinearLayout targetsBodyLayout;
    private TextView targetsToggleLabel;
    private boolean targetsExpanded = false;

    private EditText inputTargetIp;
    private EditText inputExitHost;
    private EditText inputDnsDomain;
    private EditText inputIntraAsn;
    private EditText inputCustomUrl;

    private Button runBtn;
    private ProgressBar progressBar;
    private TextView progressText;

    private LinearLayout verdictCard;
    private TextView verdictRegimeView;
    private TextView verdictMetaView;
    private LinearLayout actionsRow;

    private LinearLayout outputCard;
    private TextView outputConsoleView;

    private ProbeEngine.ProbeReport lastReport;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        mainHandler = new Handler(Looper.getMainLooper());
        runExecutor = Executors.newSingleThreadExecutor();
        buildUi();
        loadPrefs();
        refreshNetworkBanner();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshNetworkBanner();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (runExecutor != null) {
            runExecutor.shutdownNow();
        }
    }

    private void buildUi() {
        ScrollView rootScroll = new ScrollView(this);
        rootScroll.setBackgroundColor(COL_BG);
        rootScroll.setFillViewport(true);

        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(14);
        container.setPadding(pad, pad, pad, dp(24));

        // 1. Header bar
        LinearLayout headerRow = new LinearLayout(this);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView titleView = new TextView(this);
        titleView.setText("SABLE PROBE");
        titleView.setTextColor(COL_TEXT);
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 19);
        titleView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        headerRow.addView(titleView, titleLp);

        TextView badgeView = new TextView(this);
        badgeView.setText("v1.1.0 · DIAG");
        badgeView.setTextColor(COL_ACCENT);
        badgeView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        badgeView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        badgeView.setPadding(dp(8), dp(4), dp(8), dp(4));
        badgeView.setBackground(makeCardBg(COL_CARD, COL_BORDER, 6));
        headerRow.addView(badgeView);
        container.addView(headerRow);

        // 2. Live Network Banner
        networkBannerView = new TextView(this);
        networkBannerView.setTextColor(COL_CYAN);
        networkBannerView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        networkBannerView.setTypeface(Typeface.MONOSPACE);
        networkBannerView.setPadding(dp(12), dp(10), dp(12), dp(10));
        networkBannerView.setBackground(makeCardBg(COL_CARD, COL_BORDER, 8));
        networkBannerView.setOnClickListener(v -> refreshNetworkBanner());
        LinearLayout.LayoutParams netLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        netLp.topMargin = dp(10);
        container.addView(networkBannerView, netLp);

        // 3. Collapsible Optional Targets Card
        LinearLayout targetsCard = new LinearLayout(this);
        targetsCard.setOrientation(LinearLayout.VERTICAL);
        targetsCard.setBackground(makeCardBg(COL_CARD, COL_BORDER, 8));
        LinearLayout.LayoutParams tcLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        tcLp.topMargin = dp(10);

        targetsToggleLabel = new TextView(this);
        targetsToggleLabel.setText("Доп. цели (опционально) ▸");
        targetsToggleLabel.setTextColor(COL_TEXT);
        targetsToggleLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        targetsToggleLabel.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        targetsToggleLabel.setPadding(dp(12), dp(11), dp(12), dp(11));
        targetsToggleLabel.setOnClickListener(v -> toggleTargetsSection());
        targetsCard.addView(targetsToggleLabel);

        targetsBodyLayout = new LinearLayout(this);
        targetsBodyLayout.setOrientation(LinearLayout.VERTICAL);
        targetsBodyLayout.setPadding(dp(12), 0, dp(12), dp(12));
        targetsBodyLayout.setVisibility(View.GONE);

        inputTargetIp = addField(targetsBodyLayout, "Target RU IP:port (SNI матрица)", "напр. 185.x.x.x:443");
        inputExitHost = addField(targetsBodyLayout, "Exit host:port (прямой тест)", "напр. my-node.example:443");
        inputDnsDomain = addField(targetsBodyLayout, "DNS domain (TXT рекурсия)", "напр. probe.example.com");
        inputIntraAsn = addField(targetsBodyLayout, "Intra-ASN IP:port (тест шунта)", "напр. 95.x.x.x:443");
        inputCustomUrl = addField(targetsBodyLayout, "Custom HTTPS URL (S3 / CF)", "https://...");

        targetsCard.addView(targetsBodyLayout);
        container.addView(targetsCard, tcLp);

        // 4. Primary Run Button
        runBtn = new Button(this);
        runBtn.setText("ЗАПУСТИТЬ ТЕСТ");
        runBtn.setTextColor(COL_ACCENT_TEXT);
        runBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        runBtn.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        runBtn.setBackground(makeCardBg(COL_ACCENT, COL_ACCENT, 8));
        runBtn.setAllCaps(false);
        runBtn.setOnClickListener(v -> startProbe());
        LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48));
        btnLp.topMargin = dp(12);
        container.addView(runBtn, btnLp);

        // 5. Progress Bar + Status Text
        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(100);
        progressBar.setProgress(0);
        progressBar.setVisibility(View.GONE);
        LinearLayout.LayoutParams pbLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(6));
        pbLp.topMargin = dp(10);
        container.addView(progressBar, pbLp);

        progressText = new TextView(this);
        progressText.setTextColor(COL_MUTED);
        progressText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        progressText.setTypeface(Typeface.MONOSPACE);
        progressText.setVisibility(View.GONE);
        LinearLayout.LayoutParams ptLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        ptLp.topMargin = dp(4);
        container.addView(progressText, ptLp);

        // 6. Verdict Card
        verdictCard = new LinearLayout(this);
        verdictCard.setOrientation(LinearLayout.VERTICAL);
        verdictCard.setPadding(dp(12), dp(12), dp(12), dp(12));
        verdictCard.setBackground(makeCardBg(COL_CARD, COL_BORDER, 8));
        verdictCard.setVisibility(View.GONE);
        LinearLayout.LayoutParams vcLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        vcLp.topMargin = dp(12);

        verdictRegimeView = new TextView(this);
        verdictRegimeView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        verdictRegimeView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        verdictCard.addView(verdictRegimeView);

        verdictMetaView = new TextView(this);
        verdictMetaView.setTextColor(COL_TEXT);
        verdictMetaView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        verdictMetaView.setTypeface(Typeface.MONOSPACE);
        LinearLayout.LayoutParams vmLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        vmLp.topMargin = dp(6);
        verdictCard.addView(verdictMetaView, vmLp);
        container.addView(verdictCard, vcLp);

        // 7. Action Buttons Row (Copy Text, Copy JSON, Share)
        actionsRow = new LinearLayout(this);
        actionsRow.setOrientation(LinearLayout.HORIZONTAL);
        actionsRow.setVisibility(View.GONE);
        LinearLayout.LayoutParams arLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        arLp.topMargin = dp(10);

        Button copyTextBtn = makeSecondaryButton("Копировать отчёт");
        copyTextBtn.setOnClickListener(v -> copyReportText());
        actionsRow.addView(copyTextBtn, makeWeightLp(1f, 0, dp(4)));

        Button copyJsonBtn = makeSecondaryButton("Копировать JSON");
        copyJsonBtn.setOnClickListener(v -> copyReportJson());
        actionsRow.addView(copyJsonBtn, makeWeightLp(1f, dp(4), dp(4)));

        Button shareBtn = makeSecondaryButton("Поделиться");
        shareBtn.setOnClickListener(v -> shareReportText());
        actionsRow.addView(shareBtn, makeWeightLp(0.85f, dp(4), 0));

        container.addView(actionsRow, arLp);

        // 8. Monospace Output Card
        outputCard = new LinearLayout(this);
        outputCard.setOrientation(LinearLayout.VERTICAL);
        outputCard.setPadding(dp(10), dp(10), dp(10), dp(10));
        outputCard.setBackground(makeCardBg(COL_CARD, COL_BORDER, 8));
        outputCard.setVisibility(View.GONE);
        LinearLayout.LayoutParams ocLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        ocLp.topMargin = dp(10);

        outputConsoleView = new TextView(this);
        outputConsoleView.setTextColor(COL_TEXT);
        outputConsoleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        outputConsoleView.setTypeface(Typeface.MONOSPACE);
        outputConsoleView.setTextIsSelectable(true);
        outputCard.addView(outputConsoleView);

        container.addView(outputCard, ocLp);

        rootScroll.addView(container);
        setContentView(rootScroll);
    }

    private EditText addField(LinearLayout parent, String labelText, String hint) {
        TextView lbl = new TextView(this);
        lbl.setText(labelText);
        lbl.setTextColor(COL_MUTED);
        lbl.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        LinearLayout.LayoutParams llp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        llp.topMargin = dp(8);
        parent.addView(lbl, llp);

        EditText et = new EditText(this);
        et.setHint(hint);
        et.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        et.setTypeface(Typeface.MONOSPACE);
        et.setTextColor(COL_TEXT);
        et.setHintTextColor(Color.parseColor("#596375"));
        et.setSingleLine(true);
        et.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        et.setPadding(dp(10), dp(8), dp(10), dp(8));
        et.setBackground(makeCardBg(COL_ELEVATED, COL_BORDER, 6));
        LinearLayout.LayoutParams elp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        elp.topMargin = dp(4);
        parent.addView(et, elp);
        return et;
    }

    private Button makeSecondaryButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextColor(COL_TEXT);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        b.setAllCaps(false);
        b.setPadding(dp(6), dp(8), dp(6), dp(8));
        b.setBackground(makeCardBg(COL_ELEVATED, COL_BORDER, 6));
        return b;
    }

    private LinearLayout.LayoutParams makeWeightLp(float weight, int left, int right) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(40), weight);
        lp.leftMargin = left;
        lp.rightMargin = right;
        return lp;
    }

    private GradientDrawable makeCardBg(int fillColor, int strokeColor, int radiusDp) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fillColor);
        gd.setStroke(dp(1), strokeColor);
        gd.setCornerRadius(dp(radiusDp));
        return gd;
    }

    private void toggleTargetsSection() {
        targetsExpanded = !targetsExpanded;
        targetsBodyLayout.setVisibility(targetsExpanded ? View.VISIBLE : View.GONE);
        targetsToggleLabel.setText(targetsExpanded
                ? "Доп. цели (опционально) ▾"
                : "Доп. цели (опционально) ▸");
    }

    private void refreshNetworkBanner() {
        ProbeEngine.NetworkInfoSnapshot snap = ProbeEngine.inspectNetwork(this);
        networkBannerView.setText("NET: " + snap.summaryLine() + "  [↻]");
    }

    private void loadPrefs() {
        SharedPreferences prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        inputTargetIp.setText(prefs.getString("target_ip", ""));
        inputExitHost.setText(prefs.getString("exit_host", ""));
        inputDnsDomain.setText(prefs.getString("dns_domain", ""));
        inputIntraAsn.setText(prefs.getString("intra_asn", ""));
        inputCustomUrl.setText(prefs.getString("custom_url", ""));
    }

    private void savePrefs(ProbeEngine.ProbeConfig cfg) {
        getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
                .edit()
                .putString("target_ip", cfg.targetIp)
                .putString("exit_host", cfg.exitHost)
                .putString("dns_domain", cfg.dnsDomain)
                .putString("intra_asn", cfg.intraAsn)
                .putString("custom_url", cfg.customUrl)
                .apply();
    }

    private void startProbe() {
        if (isRunning) return;
        isRunning = true;

        final ProbeEngine.ProbeConfig cfg = new ProbeEngine.ProbeConfig();
        cfg.targetIp = inputTargetIp.getText().toString().trim();
        cfg.exitHost = inputExitHost.getText().toString().trim();
        cfg.dnsDomain = inputDnsDomain.getText().toString().trim();
        cfg.intraAsn = inputIntraAsn.getText().toString().trim();
        cfg.customUrl = inputCustomUrl.getText().toString().trim();
        savePrefs(cfg);

        refreshNetworkBanner();
        runBtn.setEnabled(false);
        runBtn.setText("ТЕСТ ВЫПОЛНЯЕТСЯ...");
        runBtn.setAlpha(0.7f);
        progressBar.setVisibility(View.VISIBLE);
        progressBar.setProgress(0);
        progressText.setVisibility(View.VISIBLE);
        progressText.setText("Инициализация сокетов...");
        actionsRow.setVisibility(View.GONE);

        final Context appCtx = getApplicationContext();
        runExecutor.execute(() -> {
            ProbeEngine.ProbeReport report = ProbeEngine.runAll(appCtx, cfg, (done, total, lastTarget) -> {
                final int pct = total > 0 ? Math.min(100, (done * 100) / total) : 0;
                mainHandler.post(() -> {
                    progressBar.setProgress(pct);
                    progressText.setText(String.format(Locale.US, "[%d/%d] %s", done, total, lastTarget));
                });
            });
            mainHandler.post(() -> onProbeFinished(report));
        });
    }

    private void onProbeFinished(ProbeEngine.ProbeReport report) {
        isRunning = false;
        lastReport = report;
        runBtn.setEnabled(true);
        runBtn.setText("ЗАПУСТИТЬ ТЕСТ");
        runBtn.setAlpha(1.0f);
        progressBar.setProgress(100);
        progressText.setText("Готово · " + report.results.size() + " проверок");

        renderVerdict(report);
        renderConsoleOutput(report);

        verdictCard.setVisibility(View.VISIBLE);
        actionsRow.setVisibility(View.VISIBLE);
        outputCard.setVisibility(View.VISIBLE);
    }

    private void renderVerdict(ProbeEngine.ProbeReport report) {
        ProbeEngine.Verdict v = report.verdict;
        int regimeCol;
        if ("OPEN_OR_BLACKLIST".equals(v.regime)) {
            regimeCol = COL_ACCENT;
        } else if ("STRICT_WHITELIST_ACTIVE".equals(v.regime) || "PARTIAL_FILTERING".equals(v.regime)) {
            regimeCol = COL_WARN;
        } else {
            regimeCol = COL_ERR;
        }
        verdictCard.setBackground(makeCardBg(COL_CARD, regimeCol, 8));
        verdictRegimeView.setTextColor(regimeCol);
        verdictRegimeView.setText("РЕЖИМ: " + v.regime);

        StringBuilder meta = new StringBuilder();
        meta.append("RU baseline : ").append(v.ruBaselinesOk ? "OK" : "FAIL").append("\n");
        meta.append("Global CDN  : ").append(v.globalBaselinesOk ? "OK" : "BLOCKED").append("\n");
        meta.append("IPv6        : ").append(v.ipv6Ok ? "YES" : "NO").append("\n");
        meta.append("Open paths  : ");
        if (v.viableCarriers.isEmpty()) {
            meta.append("None detected in tested set");
        } else {
            for (int i = 0; i < v.viableCarriers.size(); i++) {
                if (i > 0) meta.append(", ");
                meta.append(v.viableCarriers.get(i));
            }
        }
        verdictMetaView.setText(meta.toString());
    }

    private void renderConsoleOutput(ProbeEngine.ProbeReport report) {
        SpannableStringBuilder ssb = new SpannableStringBuilder();
        String[][] sections = {
            {"baseline", "1. Baseline Connectivity (IPv4 / IPv6)"},
            {"cdn_s3", "2. RU Cloud / CDN / S3 (<=64KB)"},
            {"streaming_cdn", "2B. RU Streaming CDN / Cloud (ALPN)"},
            {"sni_matrix", "3. Target IP x Decoy SNI Matrix"},
            {"dns", "4. DNS Resolvers & Recursive NS"},
            {"udp_intra", "5. UDP / QUIC & Intra-ASN"},
        };

        for (String[] sec : sections) {
            List<ProbeEngine.ProbeResult> items = ProbeEngine.filterGroupSorted(report.results, sec[0]);
            if (items.isEmpty()) continue;

            appendColored(ssb, "\n=== " + sec[1] + " ===\n", COL_CYAN, true);
            for (ProbeEngine.ProbeResult r : items) {
                int stCol = statusColor(r.status);
                appendColored(ssb, String.format(Locale.US, "%-14s ", r.status), stCol, true);
                String rtt = r.rttMs != null ? String.format(Locale.US, "%5.0fms ", r.rttMs) : "     - ";
                appendColored(ssb, rtt, COL_MUTED, false);
                appendColored(ssb, r.target + "\n", COL_TEXT, false);
                if (!r.detail.isEmpty()) {
                    appendColored(ssb, "   └─ " + r.detail + "\n", COL_MUTED, false);
                }
            }
        }
        outputConsoleView.setText(ssb);
    }

    private static void appendColored(SpannableStringBuilder ssb, String text, int color, boolean bold) {
        int start = ssb.length();
        ssb.append(text);
        int end = ssb.length();
        ssb.setSpan(new ForegroundColorSpan(color), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        if (bold) {
            ssb.setSpan(new StyleSpan(Typeface.BOLD), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
    }

    private static int statusColor(String status) {
        if ("PASS".equals(status) || "TCP_OPEN".equals(status) || "UDP_REACHABLE".equals(status)) {
            return COL_ACCENT;
        }
        if (status.startsWith("L7_FREEZE") || "TLS_ERR".equals(status)
                || "DNS_ERR".equals(status) || "UDP_NO_REPLY".equals(status) || "NO_DNS".equals(status)) {
            return COL_WARN;
        }
        return COL_ERR;
    }

    private void copyReportText() {
        if (lastReport == null) return;
        copyToClipboard("sable-probe-report", lastReport.toPlainTextReport());
        Toast.makeText(this, "Текстовый отчёт скопирован", Toast.LENGTH_SHORT).show();
    }

    private void copyReportJson() {
        if (lastReport == null) return;
        copyToClipboard("sable-probe-json", lastReport.toJsonReport());
        Toast.makeText(this, "JSON отчёт скопирован", Toast.LENGTH_SHORT).show();
    }

    private void shareReportText() {
        if (lastReport == null) return;
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_SUBJECT, "Sable Probe Report (" + lastReport.verdict.regime + ")");
        intent.putExtra(Intent.EXTRA_TEXT, lastReport.toPlainTextReport());
        startActivity(Intent.createChooser(intent, "Отправить отчёт"));
    }

    private void copyToClipboard(String label, String text) {
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText(label, text));
        }
    }

    private int dp(int val) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, val, getResources().getDisplayMetrics()));
    }
}
