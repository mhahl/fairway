/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    "./fairway/templates/**/*.html",
    "./fairway/ui.py"
  ],
  theme: {
    extend: {}
  },
  plugins: [require("daisyui")],
  daisyui: {
    themes: ["night", "corporate"],
    darkTheme: "night"
  }
};
