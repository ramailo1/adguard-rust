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
          bg: "#131715",
          surface: "#1a201d",
          "surface-elevated": "#212925",
          border: "#2a3530",
        },
      },
    },
  },
  plugins: [],
};
