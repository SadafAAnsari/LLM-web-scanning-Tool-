/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "Segoe UI", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "Consolas", "ui-monospace", "monospace"],
      },
      colors: {
        ink: {
          950: "#070b14",
          900: "#0b1220",
          850: "#0f1729",
          800: "#131d33",
        },
      },
      boxShadow: {
        card: "0 1px 2px rgba(2, 6, 23, 0.08), 0 8px 24px -12px rgba(2, 6, 23, 0.35)",
      },
    },
  },
  plugins: [],
};
