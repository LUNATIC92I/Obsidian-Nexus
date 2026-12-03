/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        void: '#05070a',
        ink: '#0a0d12',
        graphite: { 900: '#0f131a', 800: '#151a22', 700: '#1c222c', 600: '#262e3a', 500: '#3a4452', 400: '#5b6676', 300: '#8892a2', 200: '#b8c0cc', 100: '#dfe4ea' },
        volt: { 500: '#2f7bff', 400: '#4c8dff', 300: '#7aaaff' },
        cyan: { 400: '#22d3ee', 300: '#67e8f9' },
        flare: { 500: '#ff7a1a', 400: '#ff9447' },
        crit: '#ff3b5c',
        ok: '#2ecc8f',
      },
      fontFamily: {
        sans: ['Inter', 'ui-sans-serif', 'system-ui', 'Segoe UI', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
    },
  },
  plugins: [],
}
