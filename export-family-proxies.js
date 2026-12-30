const TITLE = "Export Family Proxies";
const PROVIDER_NAME = "proxy-list";
const DEFAULT_FINGERPRINT = "firefox";
const SHARED_MARKER = "*";

function readArguments() {
    const args = Object.create(null);

    for (const item of ($argument || "").split("&")) {
        const pos = item.indexOf("=");

        if (pos > 0) {
            args[item.slice(0, pos)] =
                decodeURIComponent(item.slice(pos + 1));
        }
    }

    for (const key of ["token", "gistId", "file"]) {
        if (!args[key]) {
            throw new Error(`Missing argument: ${key}`);
        }
    }

    if (!/^[a-f0-9]+$/i.test(args.gistId)) {
        throw new Error("Invalid Gist ID");
    }

    args.apiUrl =
        `https://api.github.com/gists/${args.gistId}`;

    return args;
}

function readProxies() {
    return new Promise((resolve, reject) => {
        $httpAPI(
            "GET",
            "/v1/profiles/current",
            { sensitive: 1 },
            result => {
                if (!result || result.error) {
                    return reject(
                        new Error("Cannot read current profile")
                    );
                }

                const profile = result.profile;

                if (typeof profile !== "string") {
                    return reject(
                        new Error("Missing profile field")
                    );
                }

                const match = profile.match(
                    /^\[Proxy\][ \t]*\r?\n([\s\S]*?)(?=^\[|(?![\s\S]))/m
                );

                if (!match) {
                    return reject(
                        new Error("Proxy section not found")
                    );
                }

                const content = match[1];

                if (!content.trim()) {
                    return reject(
                        new Error("Proxy section is empty")
                    );
                }

                if (/^\s*#!include\b/m.test(content)) {
                    return reject(
                        new Error("Unresolved Proxy includes")
                    );
                }

                resolve(content);
            }
        );
    });
}

// Split comma-separated fields, preserving quoted values.
function splitFields(text) {
    const fields = [];
    let field = "";
    let quote = null;
    let escaped = false;

    for (const ch of text) {
        if (escaped) {
            field += ch;
            escaped = false;
            continue;
        }

        if (quote && ch === "\\") {
            field += ch;
            escaped = true;
            continue;
        }

        if (quote) {
            field += ch;

            if (ch === quote) {
                quote = null;
            }

            continue;
        }

        if (ch === '"' || ch === "'") {
            quote = ch;
            field += ch;
            continue;
        }

        if (ch === ",") {
            fields.push(field.trim());
            field = "";
            continue;
        }

        field += ch;
    }

    if (quote || escaped) {
        throw new Error("Invalid quoted proxy parameter");
    }

    fields.push(field.trim());

    return fields;
}

function unquote(value) {
    value = value.trim();

    if (
        (value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'"))
    ) {
        return value
            .slice(1, -1)
            .replace(/\\(["'\\])/g, "$1");
    }

    return value;
}

function parseBoolean(value, name) {
    switch (String(value).toLowerCase()) {
        case "true":
        case "1":
            return true;

        case "false":
        case "0":
            return false;

        default:
            throw new Error(`Invalid boolean: ${name}`);
    }
}

function parseProxy(line) {
    line = line.trim();

    if (!line || /^[#;]/.test(line)) {
        return null;
    }

    const pos = line.indexOf("=");

    if (pos < 0) {
        return null;
    }

    const originalName = unquote(
        line.slice(0, pos).trim()
    );

    // Only export proxies marked with an asterisk.
    if (!originalName.includes(SHARED_MARKER)) {
        return null;
    }

    const name = originalName
        .split(SHARED_MARKER)
        .join("")
        .replace(/[ \t]{2,}/g, " ")
        .trim();

    if (!name) {
        throw new Error("Empty proxy name");
    }

    const fields = splitFields(line.slice(pos + 1));
    const type = fields[0].toLowerCase();

    if (type === "tailscale") {
        return null;
    }

    if (type !== "anytls" && type !== "vless" && type !== "h2-connect" && type !== "masque") {
        throw new Error(
            `Unsupported protocol: ${type} (${name})`
        );
    }

    if (fields.length < 3) {
        throw new Error(`Invalid proxy: ${name}`);
    }

    const server = unquote(fields[1]);
    const portText = fields[2];
    const port = Number(portText);

    if (
        !server ||
        !/^\d+$/.test(portText) ||
        !Number.isInteger(port) ||
        port < 1 ||
        port > 65535
    ) {
        throw new Error(`Invalid server or port: ${name}`);
    }

    const params = Object.create(null);

    let start = 3;

    // Surge also accepts a positional username and password.
    if ((type === "h2-connect" || type === "masque") && fields.length > 3 &&
        !/^[\w-]+\s*=/.test(fields[3])) {
        if (fields.length < 5) {
            throw new Error(`Incomplete credentials: ${name}`);
        }
        params.username = unquote(fields[3]);
        params.password = unquote(fields[4]);
        start = 5;
    }

    for (const field of fields.slice(start)) {
        const index = field.indexOf("=");

        if (index < 1) {
            continue;
        }

        const key = field
            .slice(0, index)
            .trim()
            .toLowerCase();

        params[key] = unquote(
            field.slice(index + 1)
        );
    }

    return {
        name,
        type,
        server,
        port,
        params
    };
}

function mapFingerprint(value) {
    if (!value) {
        return DEFAULT_FINGERPRINT;
    }

    const fingerprint = value.toLowerCase();

    // Surge-specific fingerprints.
    if (/^apple-\d+$/.test(fingerprint)) {
        return "safari";
    }

    if (/^chromium-\d+$/.test(fingerprint)) {
        return "chrome";
    }

    if (fingerprint === "auto") {
        return DEFAULT_FINGERPRINT;
    }

    // Explicitly disabled TLS fingerprint emulation.
    if (fingerprint === "none") {
        return null;
    }

    if (fingerprint === "ios") {
        return "iOS";
    }

    const supported = [
        "chrome",
        "firefox",
        "safari",
        "android",
        "edge",
        "360",
        "qq",
        "random"
    ];

    if (!supported.includes(fingerprint)) {
        throw new Error(
            "Unsupported client-fingerprint"
        );
    }

    return fingerprint;
}

function convertAnyTLS(proxy) {
    const p = proxy.params;

    if (!p.password) {
        throw new Error(
            `Missing password: ${proxy.name}`
        );
    }

    return {
        password: p.password,
        sni: p.sni || proxy.server
    };
}

function convertVlessGrpc(proxy) {
    const p = proxy.params;

    if (!parseBoolean(p.grpc ?? false, "grpc") ||
        parseBoolean(p.ws ?? false, "ws") ||
        parseBoolean(p.xhttp ?? false, "xhttp")) {
        throw new Error(`Expected VLESS gRPC: ${proxy.name}`);
    }

    if (!p.username?.trim()) {
        throw new Error(`Missing VLESS username: ${proxy.name}`);
    }

    if (!parseBoolean(p.tls ?? false, "tls") || p["reality-public-key"]) {
        throw new Error(`Expected VLESS gRPC with TLS: ${proxy.name}`);
    }

    const servername = p.sni || proxy.server;
    const service = p["grpc-service-name"] || "";

    if (p.flow || (p.encryption && p.encryption !== "none") ||
        (p["grpc-mode"] || "gun").toLowerCase() !== "gun" ||
        (p["grpc-authority"] && p["grpc-authority"] !== servername) ||
        service.startsWith("/")) {
        throw new Error(`Unsupported VLESS gRPC options: ${proxy.name}`);
    }

    return {
        uuid: p.username,
        tls: true,
        servername,
        network: "grpc",
        "grpc-opts": { "grpc-service-name": service },
        "packet-encoding": "xudp"
    };
}

function convertVlessXhttp(proxy) {
    const p = proxy.params;

    if (!parseBoolean(p.xhttp ?? false, "xhttp") ||
        parseBoolean(p.grpc ?? false, "grpc") ||
        parseBoolean(p.ws ?? false, "ws")) {
        throw new Error(`Expected VLESS XHTTP: ${proxy.name}`);
    }

    if (!p.username?.trim()) {
        throw new Error(`Missing VLESS username: ${proxy.name}`);
    }

    if (!parseBoolean(p.tls ?? false, "tls") || p["reality-public-key"]) {
        throw new Error(`Expected VLESS XHTTP with TLS: ${proxy.name}`);
    }

    if ((p["xhttp-mode"] || "").toLowerCase() !== "stream-one" ||
        p.flow || (p.encryption && p.encryption !== "none")) {
        throw new Error(`Expected VLESS XHTTP stream-one without flow or extra encryption: ${proxy.name}`);
    }

    const servername = p.sni || proxy.server;
    const opts = {
        path: p["xhttp-path"] || "/",
        host: p["xhttp-host"] || servername,
        mode: "stream-one"
    };

    // Mihomo disables XHTTP connection reuse unless explicitly configured.
    const reuse = { "max-concurrency": "32" };
    const limits = {
        "xhttp-xmux-max-concurrency": "max-concurrency",
        "xhttp-xmux-max-reuse-times": "c-max-reuse-times",
        "xhttp-xmux-max-request-times": "h-max-request-times",
        "xhttp-xmux-max-reusable-secs": "h-max-reusable-secs"
    };

    function readRange(key) {
        const value = p[key];
        if (!/^\d+(?:-\d+)?$/.test(value) ||
            value.split("-").some(part => !Number.isSafeInteger(Number(part))) ||
            (value.includes("-") && Number(value.split("-")[0]) > Number(value.split("-")[1]))) {
            throw new Error(`Invalid ${key}: ${proxy.name}`);
        }
        return value;
    }

    if (!Object.keys(limits).some(key => p[key] !== undefined)) {
        reuse["h-max-request-times"] = "600-900";
        reuse["h-max-reusable-secs"] = "1800-3000";
    }

    for (const [key, target] of Object.entries(limits)) {
        if (p[key] !== undefined) {
            reuse[target] = readRange(key);
        }
    }

    if (p["xhttp-padding-bytes"] !== undefined) {
        opts["x-padding-bytes"] = readRange("xhttp-padding-bytes");
    }

    const supported = new Set([
        "xhttp-path",
        "xhttp-host",
        "xhttp-mode",
        "xhttp-padding-bytes",
        ...Object.keys(limits)
    ]);

    // Do not silently drop options that might change transport behavior.
    for (const key of Object.keys(p)) {
        if (key.startsWith("xhttp-") && !supported.has(key)) {
            throw new Error(`Unsupported option ${key}: ${proxy.name}`);
        }
    }

    opts["reuse-settings"] = reuse;

    return {
        uuid: p.username,
        tls: true,
        servername,
        network: "xhttp",
        "xhttp-opts": opts,
        "packet-encoding": "xudp"
    };
}

function convertVless(proxy) {
    if (parseBoolean(proxy.params.xhttp ?? false, "xhttp")) {
        return convertVlessXhttp(proxy);
    }

    return convertVlessGrpc(proxy);
}

// masqueProfiles is URL-encoded JSON keyed by exported name (without *).
// Each entry needs "private-key" and "public-key", optionally "ip"/"ipv6".
// Only use dedicated family credentials: both keys go into the shared Gist.
function convertMasque(proxy, profiles) {
    const p = proxy.params;
    const profile = profiles?.[proxy.name];
    if (!profile || !["private-key", "public-key"].every(key =>
        typeof profile[key] === "string" && profile[key].trim())) {
        throw new Error(`Missing masqueProfiles keys for ${proxy.name}`);
    }
    if (p.alpn && p.alpn !== "h3") {
        throw new Error(`Unsupported MASQUE ALPN: ${proxy.name}`);
    }
    if (p.headers || p["server-cert-verify-name"] ||
        (p["skip-cert-verify"] && parseBoolean(p["skip-cert-verify"], "skip-cert-verify"))) {
        throw new Error(`Unsupported MASQUE headers or certificate options: ${proxy.name}`);
    }
    // Native Mihomo MASQUE authenticates with keys, not HTTP credentials.
    const result = {
        name: proxy.name,
        type: "masque",
        server: proxy.server,
        port: proxy.port,
        network: "quic",
        sni: p.sni || proxy.server,
        "private-key": profile["private-key"],
        "public-key": profile["public-key"],
        udp: true
    };
    for (const key of ["ip", "ipv6"]) {
        if (profile[key]) result[key] = profile[key];
    }
    return result;
}

function convertH2Connect(proxy) {
    const p = proxy.params;
    const result = {
        name: proxy.name,
        type: "http",
        server: proxy.server,
        port: proxy.port,
        tls: true,
        alpn: ["h2"],
        sni: p.sni || proxy.server,
        udp: true
    };

    if (p.username !== undefined || p.password !== undefined) {
        if (!p.username || p.password === undefined) {
            throw new Error(`Incomplete credentials: ${proxy.name}`);
        }
        result.username = p.username;
        result.password = p.password;
    }

    if (p["server-cert-verify-name"] &&
        p["server-cert-verify-name"] !== result.sni) {
        throw new Error(`Unsupported certificate name: ${proxy.name}`);
    }
    if (p["skip-cert-verify"] !== undefined &&
        parseBoolean(p["skip-cert-verify"], "skip-cert-verify")) {
        throw new Error(`Unsupported skip-cert-verify: ${proxy.name}`);
    }
    if (p.headers) {
        if (/[\r\n]|<random-string\(/i.test(p.headers)) {
            throw new Error(`Unsupported headers: ${proxy.name}`);
        }
        result.headers = Object.create(null);
        for (const header of p.headers.split(";")) {
            if (!header.trim()) continue;
            const colon = header.indexOf(":");
            const key = header.slice(0, colon).trim();
            if (colon < 1 || !key) throw new Error(`Invalid header: ${proxy.name}`);
            result.headers[key] = header.slice(colon + 1).trim();
        }
    }
    if (p.tfo !== undefined) {
        result.tfo = parseBoolean(p.tfo, "tfo");
    }

    return result;
}

function convertProxy(proxy, profiles) {
    const p = proxy.params;

    // Reject advanced options that cannot be safely
    // converted by this minimal mapper.
    for (const key of [
        "underlying-proxy",
        "shadow-tls-password",
        "client-cert",
        "ech-config",
        "server-cert-fingerprint-sha256"
    ]) {
        if (p[key]) {
            throw new Error(
                `Unsupported option ${key}: ${proxy.name}`
            );
        }
    }

    if (p.sni?.toLowerCase() === "off") {
        throw new Error(
            `Unsupported sni=off: ${proxy.name}`
        );
    }

    if (proxy.type === "masque") {
        return convertMasque(proxy, profiles);
    }
    if (proxy.type === "h2-connect") {
        return convertH2Connect(proxy);
    }

    const result = {
        name: proxy.name,
        type: proxy.type,
        server: proxy.server,
        port: proxy.port,
        ...(proxy.type === "anytls"
            ? convertAnyTLS(proxy)
            : convertVless(proxy))
    };

    const fingerprint = mapFingerprint(
        p["client-fingerprint"]
    );

    if (fingerprint !== null) {
        result["client-fingerprint"] = fingerprint;
    }

    result.udp = true;

    if (p["skip-cert-verify"] !== undefined) {
        result["skip-cert-verify"] = parseBoolean(
            p["skip-cert-verify"],
            "skip-cert-verify"
        );
    }

    if (p["server-cert-verify-name"]) {
        result["name-cert-verify"] =
            p["server-cert-verify-name"];
    }

    if (p.tfo !== undefined) {
        result.tfo = parseBoolean(p.tfo, "tfo");
    }

    if (p.alpn) {
        result.alpn = p.alpn
            .split(",")
            .map(value => value.trim())
            .filter(Boolean);
    }

    return result;
}

function convertProxies(content, profiles) {
    const proxies = [];
    const names = new Set();

    for (const line of content.split(/\r?\n/)) {
        const source = parseProxy(line);

        if (!source) {
            continue;
        }

        const proxy = convertProxy(source, profiles);

        if (names.has(proxy.name)) {
            throw new Error(
                `Duplicate proxy name: ${proxy.name}`
            );
        }

        names.add(proxy.name);
        proxies.push(proxy);
    }

    // Prevent accidental publication of an empty list.
    if (!proxies.length) {
        throw new Error("No shared proxies found");
    }

    return proxies;
}

// JSON scalar notation is compatible with YAML.
function yamlValue(value) {
    return JSON.stringify(value);
}

function generateYaml(proxies) {
    const lines = [
        "proxy-providers:",
        `  ${PROVIDER_NAME}:`,
        "    type: inline",
        "    payload:"
    ];

    for (const proxy of proxies) {
        lines.push(
            `      - name: ${yamlValue(proxy.name)}`
        );

        for (const [key, value] of Object.entries(proxy)) {
            if (key === "name") {
                continue;
            }

            lines.push(
                `        ${key}: ${yamlValue(value)}`
            );
        }

        lines.push("");
    }

    return lines.join("\n").trimEnd() + "\n";
}

function githubRequest(method, args, payload) {
    return new Promise((resolve, reject) => {
        const options = {
            url: args.apiUrl,
            timeout: 15,
            "auto-redirect": false,
            headers: {
                "Authorization": `Bearer ${args.token}`,
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "Surge-ExportFamilyProxies"
            }
        };

        if (payload !== undefined) {
            options.body = JSON.stringify(payload);
        }

        $httpClient[method](
            options,
            (error, response, data) => {
                if (error || !response) {
                    return reject(
                        new Error("GitHub connection failed")
                    );
                }

                if (
                    response.status < 200 ||
                    response.status >= 300
                ) {
                    return reject(
                        new Error(
                            `GitHub ${method.toUpperCase()} ` +
                            `HTTP ${response.status}`
                        )
                    );
                }

                try {
                    resolve(JSON.parse(data));
                } catch {
                    reject(
                        new Error("Invalid GitHub response")
                    );
                }
            }
        );
    });
}

async function main() {
    const args = readArguments();

    const content = await readProxies();
    let profiles;
    if (args.masqueProfiles) {
        try {
            profiles = JSON.parse(args.masqueProfiles);
        } catch {
            throw new Error("Invalid masqueProfiles JSON");
        }
    }
    const proxies = convertProxies(content, profiles);
    const yaml = generateYaml(proxies);

    const existing = await githubRequest("get", args);

    if (existing.public !== false) {
        throw new Error("Target Gist is not secret");
    }

    const current = existing.files?.[args.file];

    if (
        current &&
        !current.truncated &&
        current.content === yaml
    ) {
        return {
            title: TITLE,
            content:
                "Already up to date\n" +
                `Shared proxies: ${proxies.length}\n` +
                args.file,
            style: "info"
        };
    }

    await githubRequest("patch", args, {
        files: {
            [args.file]: {
                content: yaml
            }
        }
    });

    console.log(
        `Exported shared proxies: ${proxies.length}`
    );

    return {
        title: TITLE,
        content:
            `${current ? "File updated" : "File created"}\n` +
            `Shared proxies: ${proxies.length}\n` +
            args.file,
        style: "good"
    };
}

main()
    .catch(error => {
        console.log(error.message);

        return {
            title: TITLE,
            content: `Export failed\n${error.message}`,
            style: "error"
        };
    })
    .then(result => {
        result.content +=
            "\n" + new Date().toLocaleString();

        $done(result);
    });
