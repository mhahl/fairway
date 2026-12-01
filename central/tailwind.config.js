/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    "./sarissa/templates/**/*.html",
    "./sarissa/ui.py"
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "ui-sans-serif", "system-ui", "-apple-system", "BlinkMacSystemFont", "Segoe UI", "Roboto", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "Menlo", "Monaco", "Consolas", "monospace"],
      }
    }
  },
  plugins: [require("daisyui")],
  daisyui: {
    themes: [
      {
        "sarissa-dark": {
          "color-scheme": "dark",
          "base-300": "#0b0f19",
          "base-200": "#101626",
          "base-100": "#151d30",
          "base-content": "#e2e8f0",
          "primary": "#6366f1",
          "primary-content": "#ffffff",
          "secondary": "#818cf8",
          "secondary-content": "#0b0f19",
          "accent": "#6366f1",
          "accent-content": "#ffffff",
          "neutral": "#1e293b",
          "neutral-content": "#e2e8f0",
          "error": "#f43f5e",
          "error-content": "#ffffff",
          "warning": "#f59e0b",
          "warning-content": "#0b0f19",
          "success": "#10b981",
          "success-content": "#0b0f19",
          "info": "#38bdf8",
          "info-content": "#0b0f19",
          "--rounded-box": "0.75rem",
          "--rounded-btn": "0.5rem",
          "--rounded-badge": "0.375rem"
        },
        "sarissa-light": {
          "color-scheme": "light",
          "base-300": "#f1f5f9",
          "base-200": "#f8fafc",
          "base-100": "#ffffff",
          "base-content": "#0f172a",
          "primary": "#4f46e5",
          "primary-content": "#ffffff",
          "secondary": "#6366f1",
          "secondary-content": "#ffffff",
          "accent": "#4f46e5",
          "accent-content": "#ffffff",
          "neutral": "#e2e8f0",
          "neutral-content": "#0f172a",
          "error": "#e11d48",
          "error-content": "#ffffff",
          "warning": "#d97706",
          "warning-content": "#ffffff",
          "success": "#059669",
          "success-content": "#ffffff",
          "info": "#0284c7",
          "info-content": "#ffffff",
          "--rounded-box": "0.75rem",
          "--rounded-btn": "0.5rem",
          "--rounded-badge": "0.375rem"
        }
      }
    ],
    darkTheme: "sarissa-dark"
  }
};
