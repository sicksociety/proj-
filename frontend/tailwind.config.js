/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        border: "hsl(var(--border, 240 5.9% 90%))",
        background: "hsl(var(--background, 240 10% 3.9%))",
        foreground: "hsl(var(--foreground, 0 0% 98%))",
        card: "hsl(var(--card, 240 10% 3.9%))",
        popover: "hsl(var(--popover, 240 10% 3.9%))",
        primary: {
          DEFAULT: "hsl(var(--primary, 263.4 70% 50.4%))",
          foreground: "hsl(var(--primary-foreground, 210 20% 98%))",
        },
        destructive: {
          DEFAULT: "hsl(var(--destructive, 0 84.2% 60.2%))",
          foreground: "hsl(var(--destructive-foreground, 210 20% 98%))",
        },
      },
    },
  },
  plugins: [],
}
