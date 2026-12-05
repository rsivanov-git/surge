/*
 * Surge DPI Checker
 *
 * Features:
 * - Automatic local and external proxy discovery
 * - Tailnet / Tailscale exclusion
 * - Alive check
 * - L4-25 transfer tests
 * - Parallel connectivity (Siberian-like)
 * - Sequential transfer test
 * - Adaptive bandwidth measurement
 * - Possible traffic shaping detection
 * - Network error classification
 * - Surge Information Panel
 *
 * No persistent storage or control proxy.
 */

const KB = 1024;
const MB = 1024 * KB;

const IS_MAC =
    typeof $environment !== "undefined" &&
    /mac/i.test($environment.system || "");

const CONFIG = {
    baseUrl: "https://speed.cloudflare.com",

    // Proxy discovery
    excludeNames: /tailnet|tailscale/i,

    excludeTypes: [
        "tailscale",
        "tailnet",
        "direct",
        "reject"
    ],

    // Diagnostic concurrency
    concurrency: 3,

    // Request timeouts (seconds)
    aliveTimeout: 5,
    transferTimeout: 15,

    // Retry failed diagnostic requests
    retries: 1,

    // Alive
    aliveSize: 1 * KB,

    // L4-25
    l4Size: 64 * KB,

    // Sequential accumulated traffic
    sequentialCount: 10,
    sequentialSize: 8 * KB,

    // Siberian-like parallel requests
    parallelCount: 4,

    // Adaptive bandwidth test
    bandwidth: {
        enabled: false,

        warmupSize: 256 * KB,

        downloadSizes: (
            IS_MAC
                ? [2, 8, 16, 32, 64]
                : [2, 8, 16]
        ).map(n => n * MB),

        uploadSizes: (
            IS_MAC
                ? [1, 4, 8, 16, 32]
                : [1, 4, 8]
        ).map(n => n * MB),

        targetDurationMs: 3000,
        timeout: 45,

        minSpeedMbps: 2,

        shapingRatio: 0.4,
        shapingMinSizeRatio: 4
    }
};

const EXCLUDED_BUILTIN =
    /^(DIRECT|REJECT(?:-.*)?)$/i;

const EXCLUDED_TYPES =
    new Set(CONFIG.excludeTypes);

let uploadPayload = null;


// ==================================================
// Surge HTTP API
// ==================================================

function api(method, path, body = {}) {
    return new Promise((resolve, reject) => {
        try {
            $httpAPI(
                method,
                path,
                body,
                result => resolve(result)
            );
        } catch (error) {
            reject(error);
        }
    });
}


// ==================================================
// Proxy discovery
// ==================================================

function getPolicyType(detail) {
    if (!detail) return "";

    const type =
        detail.type ||
        detail.protocol ||
        detail.policy?.type ||
        detail.policy?.protocol ||
        "";

    if (typeof type === "string" && type) {
        return type.trim().toLowerCase();
    }

    const descriptor = [
        detail.descriptor,
        detail.policy_descriptor,
        detail["policy-descriptor"],
        detail.policy
    ].find(value => typeof value === "string");

    if (descriptor) {
        const match = descriptor.match(
            /^(?:[^=,]+=\s*)?([a-z0-9_-]+)\s*(?:,|$)/i
        );

        if (match) {
            return match[1].toLowerCase();
        }
    }

    return "";
}

async function getLocalPolicyTypes() {
    const types = new Map();

    try {
        const data = await api(
            "GET",
            "/v1/profiles/current",
            { sensitive: 0 }
        );

        const profile = data?.profile;

        if (typeof profile !== "string") {
            return types;
        }

        let section = "";

        for (const rawLine of profile.split(/\r?\n/)) {
            const line = rawLine.trim();

            const sectionMatch =
                line.match(/^\[([^\]]+)\]$/);

            if (sectionMatch) {
                section = sectionMatch[1].toLowerCase();
                continue;
            }

            if (section !== "proxy" ||
                !line ||
                line.startsWith("#") ||
                line.startsWith(";")) {
                continue;
            }

            const match = line.match(
                /^(.+?)\s*=\s*([a-z0-9_-]+)\s*(?:,|$)/i
            );

            if (match) {
                types.set(
                    match[1].trim(),
                    match[2].toLowerCase()
                );
            }
        }
    } catch (error) {
        console.log(
            `[Discovery] Profile inspection unavailable`
        );
    }

    return types;
}

async function getProxies() {
    const data = await api(
        "GET",
        "/v1/policies",
        { include_external: true }
    );

    if (!data || !Array.isArray(data.proxies)) {
        throw new Error(
            "Cannot enumerate proxy policies"
        );
    }

    const localTypes = await getLocalPolicyTypes();

    const groupNames = new Set(
        data["policy-groups"] || []
    );

    const proxies = [
        ...data.proxies.map(name => ({
            name,
            policy: name,
            external: false
        })),

        ...(data["external-policies"] || []).map(p => ({
            name: p.name,
            policy: p.identifier,
            group: p.group,
            external: true
        }))
    ];

    const seen = new Set();
    const result = [];
    let skipped = 0;

    for (const proxy of proxies) {
        if (!proxy.name ||
            !proxy.policy ||
            seen.has(proxy.policy)) {
            continue;
        }

        seen.add(proxy.policy);

        if (
            EXCLUDED_BUILTIN.test(proxy.name) ||
            CONFIG.excludeNames.test(proxy.name) ||
            (!proxy.external &&
                groupNames.has(proxy.name))
        ) {
            skipped++;

            console.log(
                `[Discovery] Skipped: ${proxy.name}`
            );

            continue;
        }

        let type = proxy.external
            ? ""
            : localTypes.get(proxy.name) || "";

        if (!type) {
            try {
                const detail = await api(
                    "GET",
                    "/v1/policies/detail",
                    { policy_name: proxy.policy }
                );

                type = getPolicyType(detail);
            } catch (error) {
                // Some external policies may not
                // support the detail endpoint.
            }
        }

        if (EXCLUDED_TYPES.has(type)) {
            skipped++;

            console.log(
                `[Discovery] Skipped: ` +
                `${proxy.name} (${type})`
            );

            continue;
        }

        result.push({
            ...proxy,
            type
        });

        console.log(
            `[Discovery] Added: ${proxy.name}` +
            ` (${type || "unknown"})`
        );
    }

    return {
        proxies: result,
        skipped
    };
}


// ==================================================
// Random upload payload
// ==================================================

function makePayload(size) {
    const payload = new Uint8Array(size);

    if (
        typeof crypto !== "undefined" &&
        typeof crypto.getRandomValues === "function"
    ) {
        const chunkSize = 65536;

        for (let offset = 0;
             offset < size;
             offset += chunkSize) {

            crypto.getRandomValues(
                payload.subarray(
                    offset,
                    Math.min(offset + chunkSize, size)
                )
            );
        }
    } else {
        for (let i = 0; i < size; i++) {
            payload[i] =
                Math.floor(Math.random() * 256);
        }
    }

    return payload;
}

function getUploadPayload(size) {
    if (!uploadPayload ||
        uploadPayload.length < size) {

        uploadPayload = null;
        uploadPayload = makePayload(size);
    }

    return uploadPayload.subarray(0, size);
}


// ==================================================
// Network error classification
// ==================================================

function classifyError(error, status, ok) {
    if (ok) return "OK";

    const message = String(error || "").toLowerCase();

    if (status >= 400) {
        return `HTTP_${status}`;
    }

    const timeout =
        /timeout|timed?\s*out/.test(message);

    if (timeout) {
        if (
            /tls|ssl/.test(message) &&
            /handshake/.test(message)
        ) {
            return "TLS_HANDSHAKE_TIMEOUT";
        }

        if (/tcp handshake|tcp connect/.test(message)) {
            return "TCP_CONNECT_TIMEOUT";
        }

        if (/write|sending/.test(message)) {
            return "WRITE_TIMEOUT";
        }

        if (/read|receiving/.test(message)) {
            return "READ_TIMEOUT";
        }

        if (/connection setup|connect/.test(message)) {
            return "SETUP_TIMEOUT";
        }

        return "TIMEOUT";
    }

    if (/connection refused/.test(message)) {
        return "CONNECTION_REFUSED";
    }

    if (/reset|broken pipe/.test(message)) {
        return "CONNECTION_RESET";
    }

    if (/certificate|trust/.test(message)) {
        return "CERTIFICATE_ERROR";
    }

    if (/handshake/.test(message)) {
        return "HANDSHAKE_ERROR";
    }

    if (/dns|resolve/.test(message)) {
        return "DNS_ERROR";
    }

    if (/memory|body too large|size limit/.test(message)) {
        return "SIZE_LIMIT";
    }

    if (status >= 300 && status < 400) {
        return `HTTP_${status}`;
    }

    return error
        ? "NETWORK_ERROR"
        : "INVALID_RESPONSE";
}


// ==================================================
// HTTP request through an exact proxy policy
// ==================================================

function request(proxy, direction, size, timeout, label) {
    return new Promise(resolve => {
        const upload = direction === "up";

        const nonce =
            Date.now().toString(36) +
            Math.random().toString(36).slice(2);

        const options = {
            url: upload
                ? `${CONFIG.baseUrl}/__up?t=${nonce}`
                : `${CONFIG.baseUrl}/__down?bytes=${size}&t=${nonce}`,

            policy: proxy.policy,
            timeout,

            "binary-mode": true,
            "auto-cookie": false,
            "auto-redirect": false,

            headers: {
                "Cache-Control": "no-cache, no-store",
                "Accept-Encoding": "identity"
            }
        };

        if (upload) {
            options.body = getUploadPayload(size);

            options.headers["Content-Type"] =
                "application/octet-stream";
        }

        // Exclude payload generation from measurement.
        const started = Date.now();

        function complete(error, response, data) {
            const elapsed = Math.max(
                1,
                Date.now() - started
            );

            const status = response
                ? Number(response.status) || 0
                : 0;

            const received = data
                ? (data.byteLength ?? data.length ?? 0)
                : 0;

            const ok =
                !error &&
                status >= 200 &&
                status < 300 &&
                (upload || received === size);

            const result = {
                label,
                direction,
                size,
                received,
                elapsed,
                status,
                ok,

                mbps: ok
                    ? size * 8 / elapsed / 1000
                    : null,

                code: classifyError(
                    error,
                    status,
                    ok
                ),

                error: error ? String(error) : ""
            };

            console.log(
                `[${proxy.name}] ${label}: ` +
                JSON.stringify(result)
            );

            resolve(result);
        }

        try {
            $httpClient[upload ? "post" : "get"](
                options,
                complete
            );
        } catch (error) {
            complete(error, null, null);
        }
    });
}


// ==================================================
// Diagnostic request with retry
// ==================================================

async function probe(proxy, direction, size, timeout, label) {
    const first = await request(
        proxy,
        direction,
        size,
        timeout,
        label
    );

    const attempts = [first];

    while (
        !attempts[attempts.length - 1].ok &&
        attempts.length <= CONFIG.retries
    ) {
        const previous =
            attempts[attempts.length - 1];

        // Avoid retrying explicit HTTP client errors.
        if (
            previous.status >= 400 &&
            previous.status < 500 &&
            previous.status !== 408 &&
            previous.status !== 429
        ) {
            break;
        }

        attempts.push(
            await request(
                proxy,
                direction,
                size,
                timeout,
                `${label}-retry`
            )
        );
    }

    const last = attempts[attempts.length - 1];

    return {
        ...last,
        attempts,
        recovered: !first.ok && last.ok
    };
}


// ==================================================
// Sequential accumulated traffic
// ==================================================

async function testSequential(proxy) {
    const results = [];

    for (let i = 0;
         i < CONFIG.sequentialCount;
         i++) {

        const result = await request(
            proxy,
            "up",
            CONFIG.sequentialSize,
            CONFIG.transferTimeout,
            `sequential-${i + 1}`
        );

        results.push(result);

        if (!result.ok) {
            break;
        }
    }

    return {
        passed: results.filter(r => r.ok).length,
        total: CONFIG.sequentialCount,
        results
    };
}


// ==================================================
// Siberian-like parallel connectivity
// ==================================================

async function testParallel(proxy) {
    const results = await Promise.all(
        Array.from(
            { length: CONFIG.parallelCount },
            (_, i) => request(
                proxy,
                "down",
                CONFIG.aliveSize,
                CONFIG.aliveTimeout,
                `parallel-${i + 1}`
            )
        )
    );

    return {
        passed: results.filter(r => r.ok).length,
        total: CONFIG.parallelCount,
        results
    };
}


// ==================================================
// Proxy diagnostics
// ==================================================

async function testProxy(proxy) {
    const result = {
        proxy,
        state: "PASS",
        warnings: []
    };

    // Alive

    result.alive = await probe(
        proxy,
        "down",
        CONFIG.aliveSize,
        CONFIG.aliveTimeout,
        "alive"
    );

    if (!result.alive.ok) {
        result.state = "FAIL";
        return result;
    }

    // L4-25 download

    result.l4Down = await probe(
        proxy,
        "down",
        CONFIG.l4Size,
        CONFIG.transferTimeout,
        "l4-download"
    );

    // L4-25 upload

    result.l4Up = await probe(
        proxy,
        "up",
        CONFIG.l4Size,
        CONFIG.transferTimeout,
        "l4-upload"
    );

    // Parallel / Siberian-like

    result.parallel = await testParallel(proxy);

    // Sequential

    result.sequential = await testSequential(proxy);

    // Evaluate diagnostic results

    if (!result.l4Down.ok) {
        result.warnings.push("L4 DOWN");
    }

    if (!result.l4Up.ok) {
        result.warnings.push("L4 UP");
    }

    if (result.parallel.passed < result.parallel.total) {
        result.warnings.push("PARALLEL");
    }

    if (
        result.sequential.passed <
        result.sequential.total
    ) {
        result.warnings.push("SEQUENTIAL");
    }

    if ([
        result.alive,
        result.l4Down,
        result.l4Up
    ].some(r => r.recovered)) {
        result.warnings.push("RECOVERED");
    }

    if (result.warnings.length) {
        result.state = "SUSPECT";
    }

    return result;
}


// ==================================================
// Median
// ==================================================

function median(values) {
    const sorted = values
        .filter(Number.isFinite)
        .sort((a, b) => a - b);

    if (!sorted.length) {
        return null;
    }

    const mid = Math.floor(sorted.length / 2);

    return sorted.length % 2
        ? sorted[mid]
        : (sorted[mid - 1] + sorted[mid]) / 2;
}


// ==================================================
// Adaptive bandwidth measurement
// ==================================================

async function testBandwidthDirection(proxy, direction) {
    const cfg = CONFIG.bandwidth;

    const sizes = direction === "down"
        ? cfg.downloadSizes
        : cfg.uploadSizes;

    const samples = [];

    console.log(
        `[Bandwidth] ${proxy.name} | ${direction}`
    );

    // Warm up connection.
    // Excluded from bandwidth measurement.

    const warmup = await request(
        proxy,
        direction,
        cfg.warmupSize,
        CONFIG.transferTimeout,
        `bandwidth-${direction}-warmup`
    );

    if (!warmup.ok) {
        return {
            ...warmup,
            samples,
            slow: false,
            possibleShaping: false
        };
    }

    let failure = null;

    // Increase payload until target duration
    // or maximum configured size is reached.

    for (const size of sizes) {
        const sample = await request(
            proxy,
            direction,
            size,
            cfg.timeout,
            `bandwidth-${direction}-${size}`
        );

        samples.push(sample);

        if (!sample.ok) {
            failure = sample;
            break;
        }

        if (
            sample.elapsed >=
            cfg.targetDurationMs
        ) {
            break;
        }
    }

    const successful =
        samples.filter(r => r.ok);

    if (!successful.length) {
        return {
            ...samples[samples.length - 1],
            samples,
            slow: false,
            possibleShaping: false
        };
    }

    const largest =
        successful[successful.length - 1];

    // Confirm bandwidth at largest successful size.

    const confirmation = await request(
        proxy,
        direction,
        largest.size,
        cfg.timeout,
        `bandwidth-${direction}-confirm`
    );

    samples.push(confirmation);

    if (!confirmation.ok && !failure) {
        failure = confirmation;
    }

    const finalSamples = samples.filter(r =>
        r.ok && r.size === largest.size
    );

    const mbps = median(
        finalSamples.map(r => r.mbps)
    );

    // Compare smaller and larger transfers.

    const baselineSamples = successful.filter(r =>
        r.size <=
        largest.size / cfg.shapingMinSizeRatio
    );

    const baselineMbps = median(
        baselineSamples.map(r => r.mbps)
    );

    const ratio = baselineMbps > 0
        ? mbps / baselineMbps
        : null;

    // Both large measurements must demonstrate
    // significant slowdown before flagging shaping.

    const possibleShaping =
        finalSamples.length >= 2 &&
        baselineMbps !== null &&
        ratio !== null &&
        ratio < cfg.shapingRatio &&
        finalSamples.every(r =>
            r.mbps <
            baselineMbps * cfg.shapingRatio
        );

    const result = {
        ok: !failure,

        direction,
        size: largest.size,
        mbps,
        baselineMbps,
        ratio,

        slow: mbps < cfg.minSpeedMbps,
        possibleShaping,

        code: failure ? failure.code : "OK",
        error: failure ? failure.error : "",

        samples
    };

    console.log(
        `[Bandwidth result] ${proxy.name}: ` +
        JSON.stringify(result)
    );

    return result;
}

async function testSpeed(proxy) {
    try {
        const down = await testBandwidthDirection(
            proxy,
            "down"
        );

        const up = await testBandwidthDirection(
            proxy,
            "up"
        );

        return {
            down,
            up,

            slow: Boolean(
                down.slow || up.slow
            ),

            possibleShaping: Boolean(
                down.possibleShaping ||
                up.possibleShaping
            )
        };
    } finally {
        uploadPayload = null;
    }
}


// ==================================================
// Parallel diagnostics scheduler
// ==================================================

async function parallelMap(items, limit, handler) {
    const results = new Array(items.length);
    let next = 0;

    async function worker() {
        while (next < items.length) {
            const index = next++;

            try {
                results[index] = await handler(
                    items[index]
                );
            } catch (error) {
                results[index] = {
                    proxy: items[index],
                    state: "FAIL",
                    warnings: [],
                    error: String(error)
                };
            }
        }
    }

    await Promise.all(
        Array.from(
            {
                length: Math.min(
                    limit,
                    items.length
                )
            },
            () => worker()
        )
    );

    return results;
}


// ==================================================
// Sequential bandwidth scheduler
// ==================================================

async function runBandwidthTests(results) {
    if (!CONFIG.bandwidth.enabled) {
        return;
    }

    for (const result of results) {
        // Skip unavailable proxies and proxies
        // that fail basic large-transfer tests.

        if (
            !result.alive?.ok ||
            !result.l4Down?.ok ||
            !result.l4Up?.ok
        ) {
            continue;
        }

        console.log(
            `[Bandwidth] Starting ${result.proxy.name}`
        );

        try {
            result.speed = await testSpeed(
                result.proxy
            );

            if (result.speed.slow) {
                result.warnings.push("SLOW");
            }

            if (result.speed.down.possibleShaping) {
                result.warnings.push(
                    "POSSIBLE SHAPING ↓"
                );
            }

            if (result.speed.up.possibleShaping) {
                result.warnings.push(
                    "POSSIBLE SHAPING ↑"
                );
            }

            if (
                !result.speed.down.ok ||
                !result.speed.up.ok
            ) {
                result.warnings.push(
                    "SPEED FAIL"
                );
            }
        } catch (error) {
            result.warnings.push("SPEED ERROR");

            console.log(
                `[Bandwidth] ${result.proxy.name}: ` +
                String(error)
            );
        } finally {
            uploadPayload = null;
        }

        if (result.warnings.length) {
            result.state = "SUSPECT";
        }
    }
}


// ==================================================
// Panel formatting
// ==================================================

function status(result) {
    if (!result) {
        return "N/A";
    }

    return result.ok
        ? "OK"
        : result.code;
}

function formatSize(bytes) {
    if (bytes >= MB) {
        return `${bytes / MB} MB`;
    }

    if (bytes >= KB) {
        return `${bytes / KB} KB`;
    }

    return `${bytes} B`;
}

function speed(result) {
    if (!result) {
        return "N/A";
    }

    if (
        result.mbps === null ||
        result.mbps === undefined
    ) {
        return result.code || "FAIL";
    }

    return (
        `${result.mbps.toFixed(1)} Mbps` +
        ` (${formatSize(result.size)})` +
        (result.ok ? "" : ` ⚠️ ${result.code}`)
    );
}

function failedProbeCodes(test) {
    if (!test?.results) {
        return "";
    }

    const codes = [
        ...new Set(
            test.results
                .filter(r => !r.ok)
                .map(r => r.code)
        )
    ];

    return codes.length
        ? ` [${codes.join(", ")}]`
        : "";
}

function formatProxy(result) {
    const icons = {
        PASS: "✅",
        SUSPECT: "⚠️",
        FAIL: "❌"
    };

    const name = result.proxy.group
        ? `${result.proxy.name} [${result.proxy.group}]`
        : result.proxy.name;

    const lines = [
        `${icons[result.state]} ${name}`
    ];

    if (result.error) {
        lines.push(result.error);
        return lines.join("\n");
    }

    if (!result.alive?.ok) {
        lines.push(
            `Alive: ${status(result.alive)}`
        );

        if (result.alive?.error) {
            lines.push(result.alive.error);
        }

        return lines.join("\n");
    }

    lines.push(
        `Alive: ${result.alive.elapsed} ms`,

        `L4: ↓ ${status(result.l4Down)}` +
        ` · ↑ ${status(result.l4Up)}`,

        `Parallel: ${result.parallel.passed}/` +
        `${result.parallel.total}` +
        failedProbeCodes(result.parallel),

        `Seq: ${result.sequential.passed}/` +
        `${result.sequential.total}` +
        failedProbeCodes(result.sequential)
    );

    if (result.speed) {
        lines.push(
            `↓ ${speed(result.speed.down)}`,
            `↑ ${speed(result.speed.up)}`
        );
    }

    if (result.warnings.length) {
        lines.push(
            result.warnings.join(" · ")
        );
    }

    return lines.join("\n");
}


// ==================================================
// Main
// ==================================================

async function main() {
    const started = Date.now();

    const discovery = await getProxies();

    const proxies = discovery.proxies;

    if (!proxies.length) {
        $done({
            title: "DPI Checker",
            content: "No eligible proxies found",
            icon: "shield",
            "icon-color": "#888888"
        });

        return;
    }

    console.log(
        `[DPI Checker] Platform: ` +
        `${IS_MAC ? "macOS" : "iOS / other"}`
    );

    console.log(
        `[DPI Checker] Proxies: ${proxies.length}, ` +
        `excluded: ${discovery.skipped}`
    );

    // Phase 1:
    // Parallel connectivity and DPI diagnostics.

    const results = await parallelMap(
        proxies,
        CONFIG.concurrency,
        testProxy
    );

    uploadPayload = null;

    // Phase 2:
    // Sequential bandwidth measurements.

    await runBandwidthTests(results);

    // Phase 3:
    // Final panel.

    const passed = results.filter(
        r => r.state === "PASS"
    ).length;

    const suspect = results.filter(
        r => r.state === "SUSPECT"
    ).length;

    const failed = results.filter(
        r => r.state === "FAIL"
    ).length;

    const duration = Math.round(
        (Date.now() - started) / 1000
    );

    const durationText = duration < 60
        ? `${duration}s`
        : `${Math.floor(duration / 60)}m ` +
          `${duration % 60}s`;

    const content = [
        `✅ ${passed}   ⚠️ ${suspect}   ❌ ${failed}`,

        ...results.map(formatProxy),

        `${durationText} · ` +
        `${new Date().toLocaleTimeString()}` +
        (discovery.skipped
            ? ` · Excluded: ${discovery.skipped}`
            : "")
    ].join("\n\n");

    $done({
        title: `DPI Checker · ${passed}/${results.length}`,

        content,

        icon: failed || suspect
            ? "shield.lefthalf.filled"
            : "checkmark.shield.fill",

        "icon-color": failed
            ? "#FF453A"
            : suspect
                ? "#FF9F0A"
                : "#30D158"
    });
}

main().catch(error => {
    uploadPayload = null;

    console.log(
        `[DPI Checker] Fatal error: ${String(error)}`
    );

    $done({
        title: "DPI Checker",
        content: String(error),
        icon: "exclamationmark.shield",
        "icon-color": "#FF453A"
    });
});
