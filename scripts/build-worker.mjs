import fs from "node:fs";
import path from "node:path";

const scanner = fs.readFileSync(path.resolve("src/scanner.mjs"), "utf8").replace(/^export /gm, "");
const worker = fs.readFileSync(path.resolve("src/worker.mjs"), "utf8").replace(/^import \{ runScan \} from "\.\/scanner\.mjs";\r?\n/, "");

fs.mkdirSync(path.resolve("dist"), { recursive: true });
fs.writeFileSync(path.resolve("dist/worker.mjs"), `// Built from src/scanner.mjs + src/worker.mjs\n${scanner}\n${worker}`);
console.log("Built dist/worker.mjs");
