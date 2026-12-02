import { useState, type FormEvent } from "react";

interface SnippetScannerProps {
  busy: boolean;
  onScan: (payload: { code: string; filename: string; language: string }) => Promise<void>;
  onSeedDemo: () => Promise<void>;
}

const DEFAULT_CODE = [
  "import subprocess",
  "",
  "def run_report(target: str):",
  "    return subprocess.run(f'ls {target}', shell=True)",
].join("\n");

export function SnippetScanner({ busy, onScan, onSeedDemo }: SnippetScannerProps) {
  const [filename, setFilename] = useState("service/handler.py");
  const [language, setLanguage] = useState("python");
  const [code, setCode] = useState(DEFAULT_CODE);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!code.trim()) {
      return;
    }
    await onScan({ code, filename, language });
  }

  return (
    <form className="panel" onSubmit={(e) => void handleSubmit(e)}>
      <div className="panel-head">
        <h2>Scan Snippet</h2>
        <button type="button" className="btn-secondary" disabled={busy} onClick={() => void onSeedDemo()}>
          Load Demo Scan
        </button>
      </div>
      <div className="row">
        <label className="field">
          <span>Filename</span>
          <input value={filename} onChange={(e) => setFilename(e.target.value)} />
        </label>
        <label className="field small-field">
          <span>Language</span>
          <select value={language} onChange={(e) => setLanguage(e.target.value)}>
            <option value="python">python</option>
            <option value="text">text / config</option>
          </select>
        </label>
      </div>
      <label className="field">
        <span>Source</span>
        <textarea
          rows={9}
          value={code}
          onChange={(e) => setCode(e.target.value)}
          spellCheck={false}
        />
      </label>
      <div className="actions">
        <button type="submit" className="btn-primary" disabled={busy}>
          {busy ? "Scanning..." : "Run Secret + AST Scan"}
        </button>
      </div>
    </form>
  );
}
