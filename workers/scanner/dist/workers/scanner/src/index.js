/**
 * Vorqara Code scanner worker entry point.
 *
 * The worker runs in an isolated container with no inbound network exposure.
 * It authenticates outbound to the API with a bearer token, receives scan
 * jobs, and executes Semgrep (SAST), OSV-Scanner (SCA) and Gitleaks (secrets)
 * against target repositories. Results are reported back to the API.
 *
 * Tool invocation and job polling are implemented in the scanner
 * integration milestone; this entry point validates configuration and
 * exits with a clear error if required settings are missing.
 */
import { SCAN_TOOLS } from "@vorqara/shared";
function requireEnv(name) {
    const value = process.env[name];
    if (!value || value === "" || value.startsWith("replace-with-")) {
        throw new Error(`Missing required environment variable: ${name}. Copy .env.example and provision real values.`);
    }
    return value;
}
function main() {
    const config = {
        apiUrl: requireEnv("SCANNER_API_BASE_URL"),
        apiToken: requireEnv("SCANNER_API_TOKEN"),
        tools: SCAN_TOOLS,
    };
    console.log(`Scanner worker configured. API: ${config.apiUrl}, tools: ${config.tools.join(", ")}`);
    console.log("Job polling and tool execution are implemented in the scanner integration milestone.");
}
main();
//# sourceMappingURL=index.js.map