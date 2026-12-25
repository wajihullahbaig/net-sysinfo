"use strict";

const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const rootDir = path.resolve(__dirname, "..");
const uiBuildDir = path.join(rootDir, "build", "ui");
const frontendDir = path.join(rootDir, "src", "frontend");
const outHeader = path.join(rootDir, "build", "generated", "embedded_ui.hpp");

const moduleOrder = [
  "contracts.js",
  "export_utils.js",
  "zoom.js",
  "state.js",
  "canvas_conduits.js",
  "canvas_clusters.js",
  "cluster_tree.js",
  "canvas_timeline.js",
  "world_map_data.js",
  "world_map.js",
  "live_world_map.js",
  "world_view.js",
  "url_probe_tab.js",
  "ping_tab.js",
  "audit_tab.js",
  "diagnostics_panel.js",
  "top_talkers.js",
  "inspector.js",
  "log_drawer.js",
  "app.js"
];

const strippedChunks = moduleOrder.map((fileName) => {
  const fullPath = path.join(uiBuildDir, fileName);
  const raw = fs.readFileSync(fullPath, "utf8");
  return raw
    .replace(/^\s*import\s+[\s\S]*?from\s+["']\.\/[^"']+["'];?\s*$/gm, "")
    .replace(/^\s*export\s+\{\s*\};?\s*$/gm, "")
    .replace(/^\s*export\s+(?=(?:const|let|var|function|class)\b)/gm, "");
});

const bundledJs = `(() => {\n"use strict";\n${strippedChunks.join("\n")}\n})();`;
new vm.Script(bundledJs, { filename: "embedded-bundle.js" });

const css = [
  fs.readFileSync(path.join(frontendDir, "styles.css"), "utf8"),
  fs.readFileSync(path.join(frontendDir, "styles_tree.css"), "utf8"),
  fs.readFileSync(path.join(frontendDir, "styles_diag.css"), "utf8"),
  fs.readFileSync(path.join(frontendDir, "styles_world.css"), "utf8")
].join("\n");
const htmlTemplate = fs.readFileSync(path.join(frontendDir, "index.html"), "utf8");

const finalHtml = htmlTemplate
  .replace("/*__INLINE_CSS__*/", () => css)
  .replace("/*__INLINE_JS__*/", () => bundledJs);

const utf8Bytes = Buffer.from(finalHtml, "utf8");
const rows = [];
for (let i = 0; i < utf8Bytes.length; i += 16) {
  const slice = utf8Bytes.subarray(i, Math.min(i + 16, utf8Bytes.length));
  rows.push("    " + Array.from(slice, (b) => `0x${b.toString(16).padStart(2, "0")}`).join(", "));
}

const headerSource = `#pragma once

#include <cstddef>
#include <cstdint>

namespace netprof {

inline constexpr uint8_t kEmbeddedIndexHtml[] = {
${rows.join(",\n")}
};

inline constexpr size_t kEmbeddedIndexHtmlSize = sizeof(kEmbeddedIndexHtml);

} // namespace netprof
`;

fs.mkdirSync(path.dirname(outHeader), { recursive: true });
fs.writeFileSync(outHeader, headerSource, "utf8");
console.log(`Embedded UI generated: ${outHeader} (${utf8Bytes.length} bytes HTML)`);
