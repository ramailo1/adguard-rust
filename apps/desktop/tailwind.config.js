/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        adguard: {
          emerald: "#67b279",
          "emerald-hover": "#5aa36b",
          "emerald-soft": "rgba(103, 178, 121, 0.14)",
          bg: "rgb(var(--adg-bg) / <alpha-value>)",
          surface: "rgb(var(--adg-surface) / <alpha-value>)",
          "surface-elevated": "rgb(var(--adg-surface-elevated) / <alpha-value>)",
          border: "rgb(var(--adg-border) / <alpha-value>)",
        },
      },
    },
  },
  plugins: [],
};
