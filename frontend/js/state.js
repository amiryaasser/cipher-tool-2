// Tool registry, hash routing, and cross-tool handoff state.

export const NAV_GROUPS = [
  {
    id: "ciphers",
    label: "Ciphers",
    tools: [
      { id: "caesar", name: "Caesar", tag: "SHIFT", icon: ["M12 3a9 9 0 1 0 9 9", "M12 7v5l3 2"] },
      { id: "playfair", name: "Playfair", tag: "5x5", icon: ["M4 4h16v16H4z", "M4 12h16M12 4v16"] },
      { id: "hill", name: "Hill", tag: "MAT", icon: ["M6 4H4v16h2", "M18 4h2v16h-2", "M9 9h2v2H9zM13 13h2v2h-2z"] },
      { id: "des", name: "DES", tag: "64b", icon: ["M4 7h16v10H4z", "M8 11h8M8 13h5"] },
      { id: "aes", name: "AES", tag: "CBC", icon: ["M12 2l8 4v6c0 5-3.5 9-8 10-4.5-1-8-5-8-10V6l8-4z"] },
      { id: "rsa", name: "RSA", tag: "PUB", icon: ["M7 14a4 4 0 1 0 3.8 5H15v-2h2v-2h3v-3H10.8A4 4 0 0 0 7 14z"] },
      { id: "sha256", name: "Hashing", tag: "SHA2", icon: ["M4 9h16M4 15h16M10 3L8 21M16 3l-2 18"] },
    ],
  },
  {
    id: "attacks",
    label: "Attacks",
    tools: [
      { id: "break-caesar", name: "Break Caesar", tag: "CHI2", icon: ["M14.5 4.5l5 5L8 21H3v-5L14.5 4.5z"] },
      { id: "break-rsa", name: "Break RSA", tag: "RHO", icon: ["M12 2v6M12 16v6M4 12h16", "M7 7l10 10"] },
    ],
  },
  {
    id: "demos",
    label: "Demos",
    tools: [
      { id: "avalanche", name: "Avalanche", tag: "BIT", icon: ["M3 12h4l3-7 4 14 3-7h4"] },
      { id: "ecb", name: "ECB Demo", tag: "MODE", icon: ["M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z"] },
      { id: "signature", name: "Signature", tag: "SIGN", icon: ["M20 6L9 17l-5-5", "M4 20h16"] },
    ],
  },
  {
    id: "labs",
    label: "More labs",
    tools: [
      { id: "otp", name: "One-Time Pad", tag: "XOR", icon: ["M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16z", "M12 8v8M8 12h8"] },
      { id: "stego", name: "Hide in Image", tag: "LSB", icon: ["M3 5h18v14H3z", "M8 13l3-3 4 4 2-2 3 3"] },
    ],
  },
];

export const ALL_TOOLS = NAV_GROUPS.flatMap((g) => g.tools.map((t) => ({ ...t, group: g.label })));

// Pending payload pushed by one tool when handing off data to another.
const handoffQueue = new Map();

export function sendToTool(toolId, payload) {
  handoffQueue.set(toolId, payload);
  window.location.hash = "#" + toolId;
}

export function takeHandoff(toolId) {
  const data = handoffQueue.get(toolId) || null;
  handoffQueue.delete(toolId);
  return data;
}

export function currentToolId() {
  const raw = (window.location.hash || "").replace(/^#\/?/, "").trim().toLowerCase();
  return ALL_TOOLS.some((t) => t.id === raw) ? raw : "caesar";
}
