import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        obsidian: "#090B10",
        panel: "#10141D",
        elevated: "#161C28",
        hairline: "#1E2534",
        cyanIntel: "#22D3EE",
        crimsonCrit: "#F43F5E",
        amberWarn: "#F59E0B",
        emeraldOk: "#10B981",
        violetSyn: "#A78BFA",
      },
      fontFamily: {
        sans: ["var(--font-inter)", "Inter", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: [
          "var(--font-jetbrains-mono)",
          "JetBrains Mono",
          "Geist Mono",
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "monospace",
        ],
      },
    },
  },
  plugins: [],
};

export default config;
