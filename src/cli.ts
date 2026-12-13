import { inspectFile } from "./analyzer.js";

async function summarizeWithOllama(summaryText: string): Promise<string> {
  const baseUrl = (process.env.OLLAMA_BASE_URL ?? "http://localhost:11434").replace(/\/+$/, "");
  const model = process.env.OLLAMA_MODEL ?? "qwen2.5-coder:3b";
  const resp = await fetch(`${baseUrl}/api/generate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model,
      stream: false,
      prompt: `You are a SOC L2 analyst. Give a 2-sentence static risk assessment:\n${summaryText}`,
    }),
  });
  if (!resp.ok) throw new Error(`Ollama HTTP ${resp.status}`);
  const data = (await resp.json()) as { response?: string };
  return data.response?.trim() || "";
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const useAi = args.includes("--ai");
  const jsonOut = args.includes("--json");
  const target = args.find((a) => !a.startsWith("--"));

  if (!target) {
    console.error("Usage: node dist/src/cli.js <file-path> [--ai] [--json]");
    process.exitCode = 1;
    return;
  }

  const report = inspectFile(target);
  let aiSummary: string | undefined;
  if (useAi) {
    aiSummary = await summarizeWithOllama(JSON.stringify(report));
  }

  if (jsonOut) {
    console.log(JSON.stringify({ ...report, aiSummary }, null, 2));
    return;
  }

  console.log(`File: ${report.file} (${report.sizeBytes} bytes)`);
  console.log(`SHA-256: ${report.sha256}`);
  console.log(`Entropy: ${report.entropy} | Risk: ${report.riskLevel}`);
  console.log(`Indicators (${report.indicators.length}): ${report.indicators.join("; ") || "None"}`);
  console.log(`URLs: ${report.urls.join(", ") || "None"} | IPs: ${report.ips.join(", ") || "None"}`);
  if (aiSummary) console.log(`\nAI Assessment: ${aiSummary}`);
}

main().catch((err: unknown) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
