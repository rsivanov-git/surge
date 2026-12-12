function readArguments() {
    const args = {};

    for (const item of ($argument || "").split("&")) {
        const pos = item.indexOf("=");

        if (pos > 0) {
            args[item.slice(0, pos)] =
                decodeURIComponent(item.slice(pos + 1));
        }
    }

    for (const key of ["token", "owner", "repo", "file"]) {
        if (!args[key]) {
            throw new Error(`Missing argument: ${key}`);
        }
    }

    args.branch = args.branch || "main";

    args.apiUrl =
        "https://api.github.com/repos/" +
        encodeURIComponent(args.owner) + "/" +
        encodeURIComponent(args.repo);

    args.filePath =
        "/contents/" +
        args.file.split("/")
            .map(encodeURIComponent)
            .join("/");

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

                if (/^\s*#!include\b/m.test(match[1])) {
                    return reject(
                        new Error("Unresolved Proxy includes")
                    );
                }

                // Match only the type immediately after the proxy name.
                const content = match[1].replace(
                    /^[^=\r\n]+=[ \t]*(?:tailscale|"tailscale"|'tailscale')[ \t]*(?=,|#|;|\/\/|$).*(?:\r?\n|$)/gim,
                    ""
                );

                if (!content.split("\n").some(line =>
                    /^(?!#|;|\/\/)[^=]+=/.test(line.trim())
                )) {
                    return reject(
                        new Error("Proxy section is empty")
                    );
                }

                resolve(content);
            }
        );
    });
}

// Encode UTF-8 text as Base64, including emoji.
function encodeBase64(text) {
    const bytes = encodeURIComponent(text).replace(
        /%([0-9A-F]{2})/g,
        (_, hex) => String.fromCharCode(parseInt(hex, 16))
    );

    const alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let result = "";

    for (let i = 0; i < bytes.length; i += 3) {
        const a = bytes.charCodeAt(i);
        const b = bytes.charCodeAt(i + 1) || 0;
        const c = bytes.charCodeAt(i + 2) || 0;

        const n = (a << 16) | (b << 8) | c;

        result += alphabet[(n >> 18) & 63];
        result += alphabet[(n >> 12) & 63];
        result += i + 1 < bytes.length
            ? alphabet[(n >> 6) & 63]
            : "=";
        result += i + 2 < bytes.length
            ? alphabet[n & 63]
            : "=";
    }

    return result;
}

function githubRequest(method, path, args, payload) {
    return new Promise((resolve, reject) => {
        const options = {
            url: args.apiUrl + path,
            timeout: 15,
            "auto-redirect": false,
            headers: {
                "Authorization": `Bearer ${args.token}`,
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "Surge-ExportProxies"
            }
        };

        if (payload !== undefined) {
            options.body = JSON.stringify(payload);
        }

        $httpClient[method](options, (error, response, data) => {
            if (error || !response) {
                return reject(
                    new Error("GitHub connection failed")
                );
            }

            let body;

            try {
                body = JSON.parse(data);
            } catch {
                return reject(
                    new Error("Invalid GitHub response")
                );
            }

            resolve({
                status: response.status,
                body
            });
        });
    });
}

async function main() {
    const args = readArguments();
    const content = await readProxies();
    const encoded = encodeBase64(content);

    // Never publish credentials to a public repository.
    const repository = await githubRequest(
        "get", "", args
    );

    if (repository.status !== 200) {
        throw new Error(
            `Repository HTTP ${repository.status}`
        );
    }

    if (repository.body.private !== true) {
        throw new Error("Target repository is not private");
    }

    const target = `${args.repo}/${args.file}`;

    const existing = await githubRequest(
        "get",
        `${args.filePath}?ref=${encodeURIComponent(args.branch)}`,
        args
    );

    if (existing.status !== 200 &&
        existing.status !== 404) {
        throw new Error(
            `GitHub GET HTTP ${existing.status}`
        );
    }

    const payload = {
        message: "Update Surge proxy list",
        content: encoded,
        branch: args.branch
    };

    if (existing.status === 200) {
        const file = existing.body;

        if (file.type !== "file" || !file.sha) {
            throw new Error("Unexpected GitHub file response");
        }

        if (file.encoding === "base64" &&
            typeof file.content === "string" &&
            file.content.replace(/\s/g, "") === encoded) {

            return {
                title: "Export Proxies",
                content:
                    "Already up to date\n" +
                    target,
                style: "info"
            };
        }

        payload.sha = file.sha;
    }

    const result = await githubRequest(
        "put",
        args.filePath,
        args,
        payload
    );

    if (result.status !== 200 &&
        result.status !== 201) {
        throw new Error(
            `GitHub PUT HTTP ${result.status}`
        );
    }

    const commit = result.body.commit?.sha?.slice(0, 7);

    const action = result.status === 201
        ? "File created"
        : "File updated";

    return {
        title: "Export Proxies",
        content:
            `${action}\n` +
            `${target}\n` +
            `Commit: ${commit || "OK"}`,
        style: "good"
    };
}

main()
    .catch(error => {
        return {
            title: "Export Proxies",
            content: `Export failed\n${error.message}`,
            style: "error"
        };
    })
    .then(result => {
        result.content +=
            "\n" + new Date().toLocaleString();

        $done(result);
    });
