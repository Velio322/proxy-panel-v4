package io.sable.probe;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.telephony.TelephonyManager;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.PortUnreachableException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.TimeZone;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Pure-Java diagnostic engine implementing all 5 modules of sable_probe.py.
 */
public final class ProbeEngine {

    public static final int DEFAULT_TIMEOUT_MS = 4000;
    public static final int READ_TARGET_BYTES = 65536;
    public static final int CHUNK_SIZE = 4096;

    public static final String[][] RU_BASELINES = {
        {"ya.ru", "443"},
        {"vk.com", "443"},
        {"gosuslugi.ru", "443"},
    };

    public static final String[][] GLOBAL_BASELINES = {
        {"cloudflare.com", "443"},
        {"google.com", "443"},
    };

    public static final String[][] CDN_S3_TARGETS = {
        {"Yandex Object Storage", "https://storage.yandexcloud.net/"},
        {"Yandex Cloud Functions", "https://functions.yandexcloud.net/"},
        {"Yandex Static CDN", "https://yastatic.net/"},
        {"Yandex Disk API", "https://cloud-api.yandex.net/"},
        {"VK Cloud S3", "https://hb.vkcs.cloud/"},
        {"Timeweb S3", "https://s3.twcstorage.ru/"},
        {"Selectel S3", "https://s3.storage.selcloud.ru/"},
        {"Cloud.ru S3 (Sber)", "https://s3.cloud.ru/"},
        {"VK Web", "https://vk.com/"},
    };

    public static final String[][] STREAMING_CDN_TARGETS = {
        {"Selectel CDN", "https://cdn.selcdn.ru/"},
        {"Selectel Cloud API", "https://api.selectel.ru/"},
        {"EdgeCenter CDN", "https://edgecenter.ru/"},
        {"Ngenix CDN", "https://ngenix.net/"},
        {"CDNvideo", "https://cdnvideo.ru/"},
        {"Cloud.ru (SberCloud)", "https://cloud.ru/"},
        {"MTS Cloud", "https://cloud.mts.ru/"},
        {"VK Cloud Console", "https://mcs.mail.ru/"},
        {"Mail.ru Cloud", "https://cloud.mail.ru/"},
        {"VK API", "https://api.vk.com/"},
        {"Yandex Cloud Console", "https://console.yandex.cloud/"},
        {"Reg.ru Cloud", "https://cloud.reg.ru/"},
        {"FirstVDS", "https://firstvds.ru/"},
        {"Beget", "https://beget.com/"},
    };

    public static final String[] DECOY_SNIS = {
        null,
        "ya.ru",
        "vk.com",
        "gosuslugi.ru",
        "ozon.ru",
        "sberbank.ru",
        "storage.yandexcloud.net",
    };

    public static final String[][] QUIC_TARGETS = {
        {"ya.ru", "443"},
        {"vk.com", "443"},
        {"cloudflare.com", "443"},
    };

    private static final Random RNG = new SecureRandom();
    private static volatile SSLSocketFactory cachedPermissiveFactory;

    private ProbeEngine() {}

    public static final class NetworkInfoSnapshot {
        public String transport = "UNKNOWN";
        public String carrier = "";
        public List<String> dnsServers = new ArrayList<>();
        public boolean vpnActive = false;

        public String summaryLine() {
            StringBuilder sb = new StringBuilder();
            sb.append(transport);
            if (!carrier.isEmpty()) {
                sb.append(" · ").append(carrier);
            }
            if (vpnActive) {
                sb.append(" · VPN ON");
            }
            if (!dnsServers.isEmpty()) {
                sb.append(" · DNS: ");
                int limit = Math.min(2, dnsServers.size());
                for (int i = 0; i < limit; i++) {
                    if (i > 0) sb.append(", ");
                    sb.append(dnsServers.get(i));
                }
            } else {
                sb.append(" · DNS: none detected");
            }
            return sb.toString();
        }
    }

    public static final class ProbeConfig {
        public String targetIp = "";
        public String exitHost = "";
        public String dnsDomain = "";
        public String intraAsn = "";
        public String customUrl = "";
        public int timeoutMs = DEFAULT_TIMEOUT_MS;
    }

    public static final class ProbeResult {
        public final String group;
        public final String target;
        public final String status;
        public final Double rttMs;
        public final int bytesRead;
        public final String detail;
        public final Map<String, String> extra;

        public ProbeResult(String group, String target, String status, Double rttMs, int bytesRead, String detail) {
            this(group, target, status, rttMs, bytesRead, detail, Collections.emptyMap());
        }

        public ProbeResult(
                String group,
                String target,
                String status,
                Double rttMs,
                int bytesRead,
                String detail,
                Map<String, String> extra) {
            this.group = group;
            this.target = target;
            this.status = status;
            this.rttMs = rttMs;
            this.bytesRead = bytesRead;
            this.detail = detail != null ? detail : "";
            this.extra = extra != null ? extra : Collections.emptyMap();
        }
    }

    public static final class Verdict {
        public String regime = "UNKNOWN";
        public boolean ruBaselinesOk;
        public boolean globalBaselinesOk;
        public boolean ipv6Ok;
        public List<String> viableCarriers = new ArrayList<>();
    }

    public static final class ProbeReport {
        public String timestampUtc;
        public String deviceModel;
        public int androidSdk;
        public NetworkInfoSnapshot network;
        public ProbeConfig config;
        public Verdict verdict;
        public List<ProbeResult> results = new ArrayList<>();

        public String toPlainTextReport() {
            StringBuilder sb = new StringBuilder();
            sb.append("sable-probe android v1.1.0\n");
            sb.append("Time    : ").append(timestampUtc).append("\n");
            sb.append("Network : ").append(network.summaryLine()).append("\n");
            sb.append("Regime  : ").append(verdict.regime).append("\n");
            sb.append("IPv6    : ").append(verdict.ipv6Ok ? "YES" : "NO").append("\n");
            sb.append("Carriers: ");
            if (verdict.viableCarriers.isEmpty()) {
                sb.append("None detected in tested set");
            } else {
                sb.append(joinStrings(verdict.viableCarriers, ", "));
            }
            sb.append("\n");

            String[][] sections = {
                {"baseline", "1. Baseline Connectivity (IPv4 / IPv6)"},
                {"cdn_s3", "2. RU Cloud / CDN / S3 / Serverless (<=64KB)"},
                {"streaming_cdn", "2B. RU Streaming CDN / Cloud Proxies (TLS + ALPN)"},
                {"sni_matrix", "3. Target IP x Decoy SNI Matrix"},
                {"dns", "4. DNS Resolvers & Recursive NS Check"},
                {"udp_intra", "5. UDP / QUIC & Intra-ASN Path Check"},
            };

            for (String[] sec : sections) {
                List<ProbeResult> items = filterGroupSorted(results, sec[0]);
                if (items.isEmpty()) continue;
                sb.append("\n=== ").append(sec[1]).append(" ===\n");
                for (ProbeResult r : items) {
                    String rtt = r.rttMs != null ? String.format(Locale.US, "%.0fms", r.rttMs) : "-";
                    sb.append(String.format(Locale.US, "%-16s | %-34s | %6s | %s\n",
                            r.status, r.target, rtt, r.detail));
                }
            }
            return sb.toString();
        }

        public String toJsonReport() {
            try {
                JSONObject root = new JSONObject();
                root.put("timestamp", timestampUtc);
                root.put("client", "sable-probe-android/1.1.0");
                root.put("device", deviceModel);
                root.put("android_sdk", androidSdk);

                JSONObject netObj = new JSONObject();
                netObj.put("transport", network.transport);
                netObj.put("carrier", network.carrier);
                netObj.put("vpn_active", network.vpnActive);
                netObj.put("dns_servers", new JSONArray(network.dnsServers));
                root.put("network", netObj);

                JSONObject cfgObj = new JSONObject();
                cfgObj.put("target_ip", config.targetIp);
                cfgObj.put("exit_host", config.exitHost);
                cfgObj.put("dns_domain", config.dnsDomain);
                cfgObj.put("intra_asn", config.intraAsn);
                cfgObj.put("custom_url", config.customUrl);
                cfgObj.put("timeout_ms", config.timeoutMs);
                root.put("args", cfgObj);

                JSONObject vObj = new JSONObject();
                vObj.put("regime", verdict.regime);
                vObj.put("ru_baselines_ok", verdict.ruBaselinesOk);
                vObj.put("global_baselines_ok", verdict.globalBaselinesOk);
                vObj.put("ipv6_ok", verdict.ipv6Ok);
                vObj.put("viable_carriers", new JSONArray(verdict.viableCarriers));
                root.put("verdict", vObj);

                JSONArray arr = new JSONArray();
                for (ProbeResult r : results) {
                    JSONObject item = new JSONObject();
                    item.put("group", r.group);
                    item.put("target", r.target);
                    item.put("status", r.status);
                    if (r.rttMs != null) {
                        item.put("rtt_ms", r.rttMs);
                    } else {
                        item.put("rtt_ms", JSONObject.NULL);
                    }
                    item.put("bytes_read", r.bytesRead);
                    item.put("detail", r.detail);
                    if (!r.extra.isEmpty()) {
                        item.put("extra", new JSONObject(r.extra));
                    }
                    arr.put(item);
                }
                root.put("results", arr);
                return root.toString(2);
            } catch (JSONException e) {
                return "{\"error\":\"" + e.getMessage() + "\"}";
            }
        }
    }

    public interface ProgressListener {
        void onProgress(int completed, int total, String lastTarget);
    }

    public static NetworkInfoSnapshot inspectNetwork(Context ctx) {
        NetworkInfoSnapshot snap = new NetworkInfoSnapshot();
        try {
            ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null) {
                Network active = cm.getActiveNetwork();
                if (active != null) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                    if (caps != null) {
                        snap.vpnActive = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                            snap.transport = "CELLULAR";
                        } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                            snap.transport = "WIFI";
                        } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                            snap.transport = "ETHERNET";
                        } else if (snap.vpnActive) {
                            snap.transport = "VPN";
                        }
                    }
                    LinkProperties lp = cm.getLinkProperties(active);
                    if (lp != null && lp.getDnsServers() != null) {
                        for (InetAddress addr : lp.getDnsServers()) {
                            String hostAddr = addr.getHostAddress();
                            if (hostAddr != null) {
                                int pct = hostAddr.indexOf('%');
                                if (pct > 0) hostAddr = hostAddr.substring(0, pct);
                                if (!snap.dnsServers.contains(hostAddr)) {
                                    snap.dnsServers.add(hostAddr);
                                }
                            }
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }

        try {
            TelephonyManager tm = (TelephonyManager) ctx.getSystemService(Context.TELEPHONY_SERVICE);
            if (tm != null) {
                String op = tm.getNetworkOperatorName();
                if (op != null) {
                    snap.carrier = op.trim();
                }
            }
        } catch (Throwable ignored) {
        }
        return snap;
    }

    public static ProbeReport runAll(Context ctx, ProbeConfig cfg, ProgressListener listener) {
        NetworkInfoSnapshot net = inspectNetwork(ctx);
        ProbeReport report = new ProbeReport();
        SimpleDateFormat iso = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
        iso.setTimeZone(TimeZone.getTimeZone("UTC"));
        report.timestampUtc = iso.format(new Date());
        report.deviceModel = Build.MANUFACTURER + " " + Build.MODEL;
        report.androidSdk = Build.VERSION.SDK_INT;
        report.network = net;
        report.config = cfg;

        List<Callable<List<ProbeResult>>> tasks = new ArrayList<>();

        // 1. Baseline IPv4 & IPv6
        List<String[]> allBaselines = new ArrayList<>();
        Collections.addAll(allBaselines, RU_BASELINES);
        Collections.addAll(allBaselines, GLOBAL_BASELINES);
        for (String[] pair : allBaselines) {
            final String host = pair[0];
            final int port = Integer.parseInt(pair[1]);
            tasks.add(() -> Collections.singletonList(
                    probeBaselineEndpoint(host, port, false, cfg.timeoutMs, host)));
            tasks.add(() -> Collections.singletonList(
                    probeBaselineEndpoint(host, port, true, cfg.timeoutMs, host)));
        }

        String exitHostTrim = trimOrEmpty(cfg.exitHost);
        if (!exitHostTrim.isEmpty()) {
            HostPort hp = parseHostPort(exitHostTrim, 443);
            tasks.add(() -> {
                String sni = isIpLiteral(hp.host) ? null : hp.host;
                TcpTlsOutcome out = probeTcpTlsEndpoint(hp.host, hp.port, false, cfg.timeoutMs, sni);
                return Collections.singletonList(new ProbeResult(
                        "baseline", "Exit " + hp.host + ":" + hp.port, out.status, out.rttMs, 0, out.detail));
            });
        }

        // 2. RU Cloud / CDN / S3 / Serverless & <=64KB stall check
        for (String[] item : CDN_S3_TARGETS) {
            final String label = item[0];
            final String url = item[1];
            tasks.add(() -> Collections.singletonList(probeHttpStream(label, url, cfg.timeoutMs)));
        }
        String customUrlTrim = trimOrEmpty(cfg.customUrl);
        if (!customUrlTrim.isEmpty()) {
            String normalizedUrl = customUrlTrim.contains("://") ? customUrlTrim : "https://" + customUrlTrim;
            tasks.add(() -> Collections.singletonList(probeHttpStream("Custom#1", normalizedUrl, cfg.timeoutMs)));
        }

        // 2B. RU Streaming CDN / Cloud Reverse-Proxy + HTTP/2 ALPN check
        for (String[] item : STREAMING_CDN_TARGETS) {
            final String label = item[0];
            final String url = item[1];
            tasks.add(() -> Collections.singletonList(probeStreamingCdnEndpoint(label, url, cfg.timeoutMs)));
        }

        // 3. Target IP x Decoy SNI Matrix
        String targetIpTrim = trimOrEmpty(cfg.targetIp);
        if (!targetIpTrim.isEmpty()) {
            HostPort thp = parseHostPort(targetIpTrim, 443);
            for (final String sni : DECOY_SNIS) {
                final String sniLabel = sni != null ? sni : "<no-sni>";
                tasks.add(() -> {
                    TcpTlsOutcome out = probeTcpTlsDirectIp(thp.host, thp.port, cfg.timeoutMs, sni);
                    return Collections.singletonList(new ProbeResult(
                            "sni_matrix",
                            thp.host + ":" + thp.port + " [SNI=" + sniLabel + "]",
                            out.status,
                            out.rttMs,
                            0,
                            out.detail));
                });
            }
        }

        // 4. DNS Resolvers & Recursive NS Check
        List<String> sysDns = net.dnsServers;
        int sysCount = Math.min(2, sysDns.size());
        String dnsDomainTrim = trimOrEmpty(cfg.dnsDomain);
        while (dnsDomainTrim.startsWith(".")) dnsDomainTrim = dnsDomainTrim.substring(1);
        while (dnsDomainTrim.endsWith(".")) dnsDomainTrim = dnsDomainTrim.substring(0, dnsDomainTrim.length() - 1);
        final String cleanDnsDomain = dnsDomainTrim;

        for (int i = 0; i < sysCount; i++) {
            final String resIp = sysDns.get(i);
            tasks.add(() -> Collections.singletonList(probeDnsUdp(resIp, "ya.ru", 1, cfg.timeoutMs)));
            tasks.add(() -> Collections.singletonList(probeDnsUdp(resIp, "example.com", 1, cfg.timeoutMs)));
            if (!cleanDnsDomain.isEmpty()) {
                final String nonce = "sp" + (100000 + RNG.nextInt(900000)) + "." + cleanDnsDomain;
                tasks.add(() -> Collections.singletonList(probeDnsUdp(resIp, nonce, 16, cfg.timeoutMs)));
            }
        }
        String[] pubDnsList = {"8.8.8.8", "1.1.1.1"};
        for (final String pubDns : pubDnsList) {
            boolean alreadyTested = false;
            for (int i = 0; i < sysCount; i++) {
                if (pubDns.equals(sysDns.get(i))) {
                    alreadyTested = true;
                    break;
                }
            }
            if (!alreadyTested) {
                tasks.add(() -> Collections.singletonList(probeDnsUdp(pubDns, "example.com", 1, cfg.timeoutMs)));
                if (sysCount == 0 && !cleanDnsDomain.isEmpty()) {
                    final String nonce = "sp" + (100000 + RNG.nextInt(900000)) + "." + cleanDnsDomain;
                    tasks.add(() -> Collections.singletonList(probeDnsUdp(pubDns, nonce, 16, cfg.timeoutMs)));
                }
            }
        }

        // 5. UDP / QUIC & Intra-ASN
        for (String[] q : QUIC_TARGETS) {
            final String qh = q[0];
            final int qp = Integer.parseInt(q[1]);
            tasks.add(() -> Collections.singletonList(probeQuicUdp(qh, qp, cfg.timeoutMs)));
        }
        if (!targetIpTrim.isEmpty()) {
            final HostPort thp = parseHostPort(targetIpTrim, 443);
            tasks.add(() -> Collections.singletonList(probeQuicUdp(thp.host, 443, cfg.timeoutMs)));
        }
        String intraAsnTrim = trimOrEmpty(cfg.intraAsn);
        if (!intraAsnTrim.isEmpty()) {
            tasks.add(() -> probeIntraAsn(intraAsnTrim, cfg.timeoutMs));
        }

        final int totalTasks = tasks.size();
        final AtomicInteger completedCount = new AtomicInteger(0);
        ExecutorService pool = Executors.newFixedThreadPool(10);
        try {
            List<Future<List<ProbeResult>>> futures = new ArrayList<>(totalTasks);
            for (Callable<List<ProbeResult>> task : tasks) {
                futures.add(pool.submit(() -> {
                    List<ProbeResult> res = task.call();
                    int done = completedCount.incrementAndGet();
                    if (listener != null && !res.isEmpty()) {
                        listener.onProgress(done, totalTasks, res.get(0).target);
                    }
                    return res;
                }));
            }
            for (Future<List<ProbeResult>> fut : futures) {
                try {
                    report.results.addAll(fut.get());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException e) {
                    Throwable cause = e.getCause();
                    report.results.add(new ProbeResult(
                            "baseline", "internal", "NET_ERR", null, 0,
                            cause != null ? cause.getMessage() : "task error"));
                }
            }
        } finally {
            pool.shutdownNow();
        }

        report.verdict = buildVerdict(report.results);
        return report;
    }

    public static List<ProbeResult> filterGroupSorted(List<ProbeResult> all, String group) {
        List<ProbeResult> out = new ArrayList<>();
        for (ProbeResult r : all) {
            if (group.equals(r.group)) out.add(r);
        }
        out.sort(Comparator.comparing(a -> a.target));
        return out;
    }

    private static ProbeResult probeBaselineEndpoint(
            String host, int port, boolean ipv6, int timeoutMs, String sni) {
        String famTag = ipv6 ? "IPv6" : "IPv4";
        TcpTlsOutcome out = probeTcpTlsEndpoint(host, port, ipv6, timeoutMs, sni);
        return new ProbeResult("baseline", famTag + " " + host + ":" + port, out.status, out.rttMs, 0, out.detail);
    }

    private static final class TcpTlsOutcome {
        final String status;
        final Double rttMs;
        final String detail;

        TcpTlsOutcome(String status, Double rttMs, String detail) {
            this.status = status;
            this.rttMs = rttMs;
            this.detail = detail;
        }
    }

    private static InetAddress resolveFamily(String host, boolean ipv6) {
        try {
            InetAddress[] addrs = InetAddress.getAllByName(host);
            for (InetAddress a : addrs) {
                if (ipv6 && a instanceof Inet6Address) return a;
                if (!ipv6 && a instanceof Inet4Address) return a;
            }
            return null;
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private static InetAddress resolvePreferV4(String host) {
        InetAddress v4 = resolveFamily(host, false);
        return v4 != null ? v4 : resolveFamily(host, true);
    }

    private static TcpTlsOutcome probeTcpTlsEndpoint(
            String host, int port, boolean ipv6, int timeoutMs, String sni) {
        String famName = ipv6 ? "IPv6" : "IPv4";
        InetAddress addr = resolveFamily(host, ipv6);
        if (addr == null) {
            return new TcpTlsOutcome("NO_DNS", null, famName + " address unavailable");
        }
        return runTcpTlsOnAddress(addr, port, famName, timeoutMs, sni);
    }

    private static TcpTlsOutcome probeTcpTlsDirectIp(
            String hostOrIp, int port, int timeoutMs, String sni) {
        InetAddress addr = resolvePreferV4(hostOrIp);
        if (addr == null) {
            return new TcpTlsOutcome("NO_DNS", null, "Address unavailable");
        }
        String famName = (addr instanceof Inet6Address) ? "IPv6" : "IPv4";
        return runTcpTlsOnAddress(addr, port, famName, timeoutMs, sni);
    }

    private static TcpTlsOutcome runTcpTlsOnAddress(
            InetAddress addr, int port, String famName, int timeoutMs, String sni) {
        String ip = cleanIp(addr);
        Socket raw = new Socket();
        long t0 = System.nanoTime();
        double tcpMs;
        try {
            raw.connect(new InetSocketAddress(addr, port), timeoutMs);
            raw.setSoTimeout(timeoutMs);
            tcpMs = elapsedMs(t0);
        } catch (SocketTimeoutException e) {
            closeQuietly(raw);
            return new TcpTlsOutcome("L3_DROP", null, famName + " " + ip + ":" + port + " connect timeout");
        } catch (ConnectException e) {
            closeQuietly(raw);
            return new TcpTlsOutcome("TCP_REFUSED", null, famName + " " + ip + ":" + port + " connection refused");
        } catch (IOException e) {
            closeQuietly(raw);
            return new TcpTlsOutcome("NET_ERR", null, famName + " " + ip + ": " + safeMsg(e));
        }

        SSLSocket tls = null;
        try {
            SSLSocketFactory factory = getPermissiveSslFactory();
            String peerHint = (sni != null && !sni.isEmpty() && !isIpLiteral(sni)) ? sni : ip;
            tls = (SSLSocket) factory.createSocket(raw, peerHint, port, true);
            tls.setSoTimeout(timeoutMs);
            applySniSetting(tls, sni);
            tls.startHandshake();
            double tlsMs = round1(elapsedMs(t0));
            SSLSession sess = tls.getSession();
            String proto = sess != null && sess.getProtocol() != null ? sess.getProtocol() : "TLS";
            String cipher = sess != null && sess.getCipherSuite() != null ? sess.getCipherSuite() : "";
            closeQuietly(tls);
            return new TcpTlsOutcome("PASS", tlsMs,
                    String.format(Locale.US, "%s · %s %s (TCP %.0fms)", ip, proto, cipher, tcpMs));
        } catch (SocketTimeoutException e) {
            closeQuietly(tls != null ? tls : raw);
            return new TcpTlsOutcome("L7_FREEZE", round1(tcpMs), ip + " TLS ServerHello timeout");
        } catch (SSLException e) {
            closeQuietly(tls != null ? tls : raw);
            String msg = safeMsg(e);
            if (isResetMessage(msg)) {
                return new TcpTlsOutcome("L7_RST", round1(tcpMs), ip + " TCP RST during TLS handshake");
            }
            return new TcpTlsOutcome("TLS_ERR", round1(tcpMs), ip + " SSL error: " + msg);
        } catch (IOException e) {
            closeQuietly(tls != null ? tls : raw);
            String msg = safeMsg(e);
            if (isResetMessage(msg)) {
                return new TcpTlsOutcome("L7_RST", round1(tcpMs), ip + " TCP RST during TLS handshake");
            }
            return new TcpTlsOutcome("TLS_ERR", round1(tcpMs), ip + " TLS OS error: " + msg);
        }
    }

    private static ProbeResult probeHttpStream(String label, String rawUrl, int timeoutMs) {
        URI uri;
        try {
            uri = URI.create(rawUrl.trim());
        } catch (IllegalArgumentException e) {
            return new ProbeResult("cdn_s3", label, "NET_ERR", null, 0, "Invalid URL");
        }
        String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase(Locale.US) : "https";
        String host = uri.getHost();
        if (host == null || host.isEmpty()) {
            return new ProbeResult("cdn_s3", label, "NET_ERR", null, 0, "Missing host");
        }
        int port = uri.getPort();
        if (port <= 0) port = "https".equals(scheme) ? 443 : 80;
        String path = uri.getRawPath();
        if (path == null || path.isEmpty()) path = "/";
        if (uri.getRawQuery() != null && !uri.getRawQuery().isEmpty()) {
            path = path + "?" + uri.getRawQuery();
        }
        String targetName = label + " (" + host + ")";

        InetAddress addr = resolvePreferV4(host);
        if (addr == null) {
            return new ProbeResult("cdn_s3", targetName, "NO_DNS", null, 0, "DNS resolution failed");
        }
        String ip = cleanIp(addr);

        Socket raw = new Socket();
        long t0 = System.nanoTime();
        try {
            raw.connect(new InetSocketAddress(addr, port), timeoutMs);
            raw.setSoTimeout(timeoutMs);
        } catch (SocketTimeoutException e) {
            closeQuietly(raw);
            return new ProbeResult("cdn_s3", targetName, "L3_DROP", null, 0, ip + ":" + port + " timeout");
        } catch (IOException e) {
            closeQuietly(raw);
            return new ProbeResult("cdn_s3", targetName, "NET_ERR", null, 0, ip + ": " + safeMsg(e));
        }

        Socket conn = raw;
        try {
            if ("https".equals(scheme)) {
                SSLSocket tls = (SSLSocket) getPermissiveSslFactory().createSocket(raw, host, port, true);
                tls.setSoTimeout(timeoutMs);
                applySniSetting(tls, host);
                tls.startHandshake();
                conn = tls;
            }
        } catch (SocketTimeoutException e) {
            closeQuietly(conn);
            return new ProbeResult("cdn_s3", targetName, "L7_FREEZE", null, 0, ip + " TLS handshake timeout");
        } catch (IOException e) {
            closeQuietly(conn);
            String msg = safeMsg(e);
            if (isResetMessage(msg)) {
                return new ProbeResult("cdn_s3", targetName, "L7_RST", null, 0, ip + " TLS RST");
            }
            return new ProbeResult("cdn_s3", targetName, "TLS_ERR", null, 0, ip + ": " + msg);
        }

        String req = "GET " + path + " HTTP/1.1\r\n"
                + "Host: " + host + "\r\n"
                + "User-Agent: Mozilla/5.0\r\n"
                + "Accept: */*\r\n"
                + "Connection: close\r\n\r\n";

        int total = 0;
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try {
            OutputStream out = conn.getOutputStream();
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = conn.getInputStream();
            byte[] buf = new byte[CHUNK_SIZE];
            while (total < READ_TARGET_BYTES) {
                int toRead = Math.min(buf.length, READ_TARGET_BYTES - total);
                int n = in.read(buf, 0, toRead);
                if (n <= 0) break;
                baos.write(buf, 0, n);
                total += n;
            }
        } catch (SocketTimeoutException e) {
            double rtt = round1(elapsedMs(t0));
            double kb = total / 1024.0;
            closeQuietly(conn);
            String st = String.format(Locale.US, "L7_FREEZE@%.1fKB", kb);
            return new ProbeResult("cdn_s3", targetName, st, rtt, total, ip + " stalled after " + total + " bytes");
        } catch (IOException e) {
            double rtt = round1(elapsedMs(t0));
            closeQuietly(conn);
            String msg = safeMsg(e);
            if (isResetMessage(msg)) {
                return new ProbeResult("cdn_s3", targetName, "L7_RST", rtt, total, ip + " reset after " + total + " bytes");
            }
            return new ProbeResult("cdn_s3", targetName, "NET_ERR", rtt, total, msg);
        }

        double rtt = round1(elapsedMs(t0));
        closeQuietly(conn);
        String head = new String(baos.toByteArray(), 0, Math.min(baos.size(), 128), StandardCharsets.ISO_8859_1);
        int crlf = head.indexOf("\r\n");
        String statusLine = crlf >= 0 ? head.substring(0, crlf) : head;
        String[] parts = statusLine.split(" ");
        String httpCode = parts.length >= 2 ? parts[1] : "?";
        Map<String, String> extra = new LinkedHashMap<>();
        extra.put("http_status", httpCode);
        extra.put("ip", ip);
        return new ProbeResult(
                "cdn_s3",
                targetName,
                "PASS",
                rtt,
                total,
                ip + " · HTTP " + httpCode + " · " + total + " B",
                extra);
    }

    private static ProbeResult probeStreamingCdnEndpoint(String label, String rawUrl, int timeoutMs) {
        URI uri;
        try {
            uri = URI.create(rawUrl.trim());
        } catch (IllegalArgumentException e) {
            return new ProbeResult("streaming_cdn", label, "NET_ERR", null, 0, "Invalid URL");
        }
        String host = uri.getHost();
        if (host == null || host.isEmpty()) {
            return new ProbeResult("streaming_cdn", label, "NET_ERR", null, 0, "Missing host");
        }
        int port = uri.getPort() > 0 ? uri.getPort() : 443;
        String targetName = label + " (" + host + ")";

        InetAddress addr = resolvePreferV4(host);
        if (addr == null) {
            return new ProbeResult("streaming_cdn", targetName, "NO_DNS", null, 0, "DNS resolution failed");
        }
        String ip = cleanIp(addr);

        Socket raw = new Socket();
        long t0 = System.nanoTime();
        double tcpMs;
        try {
            raw.connect(new InetSocketAddress(addr, port), timeoutMs);
            raw.setSoTimeout(timeoutMs);
            tcpMs = elapsedMs(t0);
        } catch (SocketTimeoutException e) {
            closeQuietly(raw);
            return new ProbeResult("streaming_cdn", targetName, "L3_DROP", null, 0, ip + ":" + port + " connect timeout");
        } catch (ConnectException e) {
            closeQuietly(raw);
            return new ProbeResult("streaming_cdn", targetName, "TCP_REFUSED", null, 0, ip + ":" + port + " connection refused");
        } catch (IOException e) {
            closeQuietly(raw);
            return new ProbeResult("streaming_cdn", targetName, "NET_ERR", null, 0, ip + ": " + safeMsg(e));
        }

        SSLSocket tls = null;
        try {
            tls = (SSLSocket) getPermissiveSslFactory().createSocket(raw, host, port, true);
            tls.setSoTimeout(timeoutMs);
            applySniAndAlpnSetting(tls, host, true);
            tls.startHandshake();
            double tlsMs = round1(elapsedMs(t0));
            SSLSession sess = tls.getSession();
            String proto = sess != null && sess.getProtocol() != null ? sess.getProtocol() : "TLS";
            String alpn = "";
            if (Build.VERSION.SDK_INT >= 29) {
                try {
                    alpn = tls.getApplicationProtocol();
                } catch (Throwable ignored) {
                }
            }
            if (alpn == null || alpn.isEmpty()) alpn = "-";
            closeQuietly(tls);

            Map<String, String> extra = new LinkedHashMap<>();
            extra.put("ip", ip);
            extra.put("alpn", alpn);
            return new ProbeResult(
                    "streaming_cdn",
                    targetName,
                    "PASS",
                    tlsMs,
                    0,
                    String.format(Locale.US, "%s · %s · ALPN=%s (TCP %.0fms)", ip, proto, alpn, tcpMs),
                    extra);
        } catch (SocketTimeoutException e) {
            closeQuietly(tls != null ? tls : raw);
            return new ProbeResult("streaming_cdn", targetName, "L7_FREEZE", round1(tcpMs), 0, ip + " TLS handshake timeout");
        } catch (IOException e) {
            closeQuietly(tls != null ? tls : raw);
            String msg = safeMsg(e);
            if (isResetMessage(msg)) {
                return new ProbeResult("streaming_cdn", targetName, "L7_RST", round1(tcpMs), 0, ip + " TLS RST");
            }
            return new ProbeResult("streaming_cdn", targetName, "TLS_ERR", round1(tcpMs), 0, ip + ": " + msg);
        }
    }

    private static ProbeResult probeDnsUdp(String resolverIp, String qname, int qtype, int timeoutMs) {
        String qtypeName = qtype == 16 ? "TXT" : "A";
        String label = resolverIp + " -> " + qname + " (" + qtypeName + ")";
        int txid = 1000 + RNG.nextInt(64000);
        byte[] packet = encodeDnsQuery(txid, qname, qtype);
        DatagramSocket sock = null;
        long t0 = System.nanoTime();
        try {
            InetAddress resAddr = InetAddress.getByName(resolverIp);
            sock = new DatagramSocket();
            sock.setSoTimeout(timeoutMs);
            DatagramPacket outPkt = new DatagramPacket(packet, packet.length, resAddr, 53);
            sock.send(outPkt);
            byte[] buf = new byte[4096];
            DatagramPacket inPkt = new DatagramPacket(buf, buf.length);
            sock.receive(inPkt);
            double rtt = round1(elapsedMs(t0));
            int len = inPkt.getLength();
            DnsDecode dec = decodeDnsRcode(buf, len, txid);
            return new ProbeResult(
                    "dns",
                    label,
                    dec.ok ? "PASS" : "DNS_ERR",
                    rtt,
                    len,
                    dec.info);
        } catch (SocketTimeoutException e) {
            return new ProbeResult("dns", label, "L3_DROP", null, 0, "UDP:53 timeout");
        } catch (IOException e) {
            return new ProbeResult("dns", label, "NET_ERR", null, 0, safeMsg(e));
        } finally {
            closeQuietly(sock);
        }
    }

    private static byte[] encodeDnsQuery(int txid, String qname, int qtype) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // Header: txid, flags=0x0100 (RD=1), qd=1, an=0, ns=0, ar=1 (EDNS0)
        writeU16(out, txid);
        writeU16(out, 0x0100);
        writeU16(out, 1);
        writeU16(out, 0);
        writeU16(out, 0);
        writeU16(out, 1);

        String trimmed = qname.trim();
        while (trimmed.startsWith(".")) trimmed = trimmed.substring(1);
        while (trimmed.endsWith(".")) trimmed = trimmed.substring(0, trimmed.length() - 1);
        for (String part : trimmed.split("\\.")) {
            if (part.isEmpty()) continue;
            byte[] b = part.getBytes(StandardCharsets.US_ASCII);
            out.write(b.length & 0xFF);
            out.write(b, 0, b.length);
        }
        out.write(0);
        writeU16(out, qtype);
        writeU16(out, 1); // IN class

        // EDNS0 OPT pseudo-RR
        out.write(0);
        writeU16(out, 41);
        writeU16(out, 1232);
        writeU16(out, 0);
        writeU16(out, 0);
        writeU16(out, 0);
        return out.toByteArray();
    }

    private static final class DnsDecode {
        final boolean ok;
        final String info;

        DnsDecode(boolean ok, String info) {
            this.ok = ok;
            this.info = info;
        }
    }

    private static DnsDecode decodeDnsRcode(byte[] resp, int len, int expectedTxid) {
        if (len < 12) return new DnsDecode(false, "truncated DNS header");
        int txid = readU16(resp, 0);
        int flags = readU16(resp, 2);
        int ancount = readU16(resp, 6);
        if (txid != expectedTxid) return new DnsDecode(false, "txid mismatch");
        int rcode = flags & 0x0F;
        String rname;
        switch (rcode) {
            case 0: rname = "NOERROR"; break;
            case 1: rname = "FORMERR"; break;
            case 2: rname = "SERVFAIL"; break;
            case 3: rname = "NXDOMAIN"; break;
            case 5: rname = "REFUSED"; break;
            default: rname = "RCODE=" + rcode; break;
        }
        boolean ok = (rcode == 0 || rcode == 3);
        return new DnsDecode(ok, rname + ", answers=" + ancount);
    }

    private static ProbeResult probeQuicUdp(String host, int port, int timeoutMs) {
        InetAddress addr = resolvePreferV4(host);
        if (addr == null) {
            return new ProbeResult("udp_intra", "QUIC " + host + ":" + port, "NO_DNS", null, 0, "No IP address");
        }
        String ip = cleanIp(addr);

        // RFC 9000 Version Negotiation trigger packet (unsupported version 0x0a0a0a0a, 1200B padded)
        byte[] pkt = new byte[1200];
        pkt[0] = (byte) 0xC0;
        pkt[1] = 0x0a;
        pkt[2] = 0x0a;
        pkt[3] = 0x0a;
        pkt[4] = 0x0a;
        pkt[5] = 8;
        byte[] dcid = new byte[8];
        byte[] scid = new byte[8];
        RNG.nextBytes(dcid);
        RNG.nextBytes(scid);
        System.arraycopy(dcid, 0, pkt, 6, 8);
        pkt[14] = 8;
        System.arraycopy(scid, 0, pkt, 15, 8);

        DatagramSocket sock = null;
        long t0 = System.nanoTime();
        try {
            sock = new DatagramSocket();
            sock.setSoTimeout(timeoutMs);
            sock.send(new DatagramPacket(pkt, pkt.length, addr, port));
            byte[] buf = new byte[2048];
            DatagramPacket inPkt = new DatagramPacket(buf, buf.length);
            sock.receive(inPkt);
            double rtt = round1(elapsedMs(t0));
            return new ProbeResult(
                    "udp_intra",
                    "QUIC " + host + ":" + port,
                    "PASS",
                    rtt,
                    inPkt.getLength(),
                    ip + " replied (" + inPkt.getLength() + " B UDP)");
        } catch (SocketTimeoutException e) {
            return new ProbeResult("udp_intra", "QUIC " + host + ":" + port, "UDP_DROP", null, 0,
                    ip + " no UDP:" + port + " response");
        } catch (IOException e) {
            return new ProbeResult("udp_intra", "QUIC " + host + ":" + port, "NET_ERR", null, 0, safeMsg(e));
        } finally {
            closeQuietly(sock);
        }
    }

    private static List<ProbeResult> probeIntraAsn(String target, int timeoutMs) {
        HostPort hp = parseHostPort(target, 443);
        List<ProbeResult> out = new ArrayList<>();
        String sni = isIpLiteral(hp.host) ? null : hp.host;
        TcpTlsOutcome tcpOut = probeTcpTlsEndpoint(hp.host, hp.port, false, timeoutMs, sni);
        String st = "TLS_ERR".equals(tcpOut.status) ? "TCP_OPEN" : tcpOut.status;
        out.add(new ProbeResult("udp_intra", "Intra-ASN TCP " + hp.host + ":" + hp.port,
                st, tcpOut.rttMs, 0, tcpOut.detail));

        InetAddress addr = resolvePreferV4(hp.host);
        if (addr != null) {
            String ip = cleanIp(addr);
            DatagramSocket sock = null;
            long t0 = System.nanoTime();
            try {
                sock = new DatagramSocket();
                sock.setSoTimeout(timeoutMs);
                sock.connect(addr, hp.port);
                byte[] msg = "sable-probe-udp".getBytes(StandardCharsets.US_ASCII);
                sock.send(new DatagramPacket(msg, msg.length));
                byte[] buf = new byte[512];
                DatagramPacket inPkt = new DatagramPacket(buf, buf.length);
                sock.receive(inPkt);
                double rtt = round1(elapsedMs(t0));
                out.add(new ProbeResult("udp_intra", "Intra-ASN UDP " + hp.host + ":" + hp.port,
                        "PASS", rtt, inPkt.getLength(), ip + " replied"));
            } catch (PortUnreachableException e) {
                double rtt = round1(elapsedMs(t0));
                out.add(new ProbeResult("udp_intra", "Intra-ASN UDP " + hp.host + ":" + hp.port,
                        "UDP_REACHABLE", rtt, 0, ip + " reached (ICMP Port Unreachable received)"));
            } catch (SocketTimeoutException e) {
                out.add(new ProbeResult("udp_intra", "Intra-ASN UDP " + hp.host + ":" + hp.port,
                        "UDP_NO_REPLY", null, 0, "No echo (normal unless echo server runs)"));
            } catch (IOException e) {
                out.add(new ProbeResult("udp_intra", "Intra-ASN UDP " + hp.host + ":" + hp.port,
                        "NET_ERR", null, 0, safeMsg(e)));
            } finally {
                closeQuietly(sock);
            }
        }
        return out;
    }

    public static Verdict buildVerdict(List<ProbeResult> results) {
        Verdict v = new Verdict();
        List<ProbeResult> baseline = new ArrayList<>();
        List<ProbeResult> cdnS3 = new ArrayList<>();
        List<ProbeResult> streamingCdn = new ArrayList<>();
        List<ProbeResult> sniMatrix = new ArrayList<>();
        List<ProbeResult> dns = new ArrayList<>();
        List<ProbeResult> udpIntra = new ArrayList<>();

        for (ProbeResult r : results) {
            switch (r.group) {
                case "baseline": baseline.add(r); break;
                case "cdn_s3": cdnS3.add(r); break;
                case "streaming_cdn": streamingCdn.add(r); break;
                case "sni_matrix": sniMatrix.add(r); break;
                case "dns": dns.add(r); break;
                case "udp_intra": udpIntra.add(r); break;
            }
        }

        for (ProbeResult r : baseline) {
            if ("PASS".equals(r.status)) {
                for (String[] b : RU_BASELINES) {
                    if (r.target.contains(b[0])) v.ruBaselinesOk = true;
                }
                for (String[] g : GLOBAL_BASELINES) {
                    if (r.target.contains(g[0])) v.globalBaselinesOk = true;
                }
                if (r.target.contains("IPv6")) v.ipv6Ok = true;
            }
        }

        if (v.globalBaselinesOk && v.ruBaselinesOk) {
            v.regime = "OPEN_OR_BLACKLIST";
        } else if (v.ruBaselinesOk) {
            v.regime = "STRICT_WHITELIST_ACTIVE";
        } else if (!v.globalBaselinesOk) {
            v.regime = "OFFLINE_OR_TOTAL_BLOCK";
        } else {
            v.regime = "PARTIAL_FILTERING";
        }

        for (ProbeResult r : cdnS3) {
            if ("PASS".equals(r.status) && (r.target.contains("S3") || r.target.contains("Storage")
                    || r.target.contains("CDN") || r.target.contains("Custom"))) {
                addUnique(v.viableCarriers, "CDN / Object Storage Dead-Drop");
            }
            if ("PASS".equals(r.status) && r.target.contains("Functions")) {
                addUnique(v.viableCarriers, "Serverless Cloud Functions");
            }
        }
        for (ProbeResult r : streamingCdn) {
            if ("PASS".equals(r.status) && (r.target.contains("CDN")
                    || r.target.contains("Cloud.ru") || r.target.contains("MTS Cloud"))) {
                addUnique(v.viableCarriers, "Streaming RU CDN / Cloud Proxy");
                break;
            }
        }
        for (ProbeResult r : sniMatrix) {
            if ("PASS".equals(r.status)) {
                addUnique(v.viableCarriers, "White-CIDR + Decoy SNI Relay");
                break;
            }
        }
        for (ProbeResult r : dns) {
            if ("PASS".equals(r.status) && r.target.contains("TXT")) {
                addUnique(v.viableCarriers, "Recursive DNS Bootstrap / Tunnel");
                break;
            }
        }
        if (v.ipv6Ok) {
            addUnique(v.viableCarriers, "IPv6 Transport");
        }
        for (ProbeResult r : udpIntra) {
            if ("PASS".equals(r.status) && r.target.contains("QUIC")) {
                addUnique(v.viableCarriers, "UDP / QUIC");
            }
            if (r.target.contains("Intra-ASN")
                    && ("PASS".equals(r.status) || "TCP_OPEN".equals(r.status) || "UDP_REACHABLE".equals(r.status))) {
                addUnique(v.viableCarriers, "Intra-ASN Fixed-Line Shunt");
            }
        }
        return v;
    }

    private static SSLSocketFactory getPermissiveSslFactory() {
        if (cachedPermissiveFactory != null) return cachedPermissiveFactory;
        synchronized (ProbeEngine.class) {
            if (cachedPermissiveFactory != null) return cachedPermissiveFactory;
            try {
                TrustManager[] trustAll = new TrustManager[]{
                    new X509TrustManager() {
                        @Override public void checkClientTrusted(X509Certificate[] chain, String authType) {}
                        @Override public void checkServerTrusted(X509Certificate[] chain, String authType) {}
                        @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                    }
                };
                SSLContext sc = SSLContext.getInstance("TLS");
                sc.init(null, trustAll, new SecureRandom());
                cachedPermissiveFactory = sc.getSocketFactory();
                return cachedPermissiveFactory;
            } catch (Exception e) {
                return (SSLSocketFactory) SSLSocketFactory.getDefault();
            }
        }
    }

    private static void applySniSetting(SSLSocket tls, String sni) {
        applySniAndAlpnSetting(tls, sni, false);
    }

    private static void applySniAndAlpnSetting(SSLSocket tls, String sni, boolean advertiseH2) {
        try {
            SSLParameters params = tls.getSSLParameters();
            if (sni != null && !sni.isEmpty() && !isIpLiteral(sni)) {
                params.setServerNames(Collections.singletonList(new SNIHostName(sni)));
            } else {
                params.setServerNames(Collections.emptyList());
            }
            if (advertiseH2 && Build.VERSION.SDK_INT >= 29) {
                params.setApplicationProtocols(new String[]{"h2", "http/1.1"});
            }
            tls.setSSLParameters(params);
        } catch (IllegalArgumentException | UnsupportedOperationException ignored) {
        }
    }

    public static final class HostPort {
        public final String host;
        public final int port;

        HostPort(String host, int port) {
            this.host = host;
            this.port = port;
        }
    }

    public static HostPort parseHostPort(String raw, int defaultPort) {
        String s = raw != null ? raw.trim() : "";
        if (s.startsWith("[") && s.contains("]")) {
            int end = s.indexOf(']');
            String host = s.substring(1, end);
            String rest = s.substring(end + 1);
            if (rest.startsWith(":") && isDigits(rest.substring(1))) {
                return new HostPort(host, Integer.parseInt(rest.substring(1)));
            }
            return new HostPort(host, defaultPort);
        }
        int firstColon = s.indexOf(':');
        if (firstColon > 0 && firstColon == s.lastIndexOf(':')) {
            String host = s.substring(0, firstColon);
            String portStr = s.substring(firstColon + 1);
            if (isDigits(portStr)) {
                return new HostPort(host, Integer.parseInt(portStr));
            }
        }
        return new HostPort(s, defaultPort);
    }

    private static boolean isIpLiteral(String host) {
        if (host == null || host.isEmpty()) return false;
        if (host.indexOf(':') >= 0) return true; // IPv6 literal
        String[] parts = host.split("\\.");
        if (parts.length != 4) return false;
        for (String p : parts) {
            if (!isDigits(p)) return false;
            int val = Integer.parseInt(p);
            if (val < 0 || val > 255) return false;
        }
        return true;
    }

    private static boolean isDigits(String s) {
        if (s == null || s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        return true;
    }

    private static boolean isResetMessage(String msg) {
        if (msg == null) return false;
        String lower = msg.toLowerCase(Locale.US);
        return lower.contains("reset") || lower.contains("econnreset") || lower.contains("broken pipe");
    }

    private static String cleanIp(InetAddress addr) {
        String s = addr.getHostAddress();
        if (s == null) return "";
        int pct = s.indexOf('%');
        return pct > 0 ? s.substring(0, pct) : s;
    }

    private static String trimOrEmpty(String s) {
        return s == null ? "" : s.trim();
    }

    private static String safeMsg(Throwable t) {
        String m = t.getMessage();
        return (m != null && !m.isEmpty()) ? m : t.getClass().getSimpleName();
    }

    private static double elapsedMs(long t0Nano) {
        return (System.nanoTime() - t0Nano) / 1_000_000.0;
    }

    private static double round1(double val) {
        return Math.round(val * 10.0) / 10.0;
    }

    private static void writeU16(ByteArrayOutputStream out, int v) {
        out.write((v >> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    private static int readU16(byte[] b, int off) {
        return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
    }

    private static void addUnique(List<String> list, String value) {
        if (!list.contains(value)) list.add(value);
    }

    private static String joinStrings(List<String> list, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(sep);
            sb.append(list.get(i));
        }
        return sb.toString();
    }

    private static void closeQuietly(Socket s) {
        if (s != null) {
            try { s.close(); } catch (IOException ignored) {}
        }
    }

    private static void closeQuietly(DatagramSocket s) {
        if (s != null) {
            try { s.close(); } catch (Exception ignored) {}
        }
    }
}
