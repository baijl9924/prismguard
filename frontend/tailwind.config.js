/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: [
          '"IBM Plex Sans"',
          '"PingFang SC"',
          '"Hiragino Sans GB"',
          '"Noto Sans SC"',
          '"Microsoft YaHei"',
          'system-ui',
          'sans-serif',
        ],
        mono: ['"IBM Plex Mono"', '"SFMono-Regular"', 'Consolas', 'monospace'],
      },
      colors: {
        intranet: {
          bg: '#F6F8FB',
          surface: '#FFFFFF',
          subtle: '#EEF2F7',
          ink: '#0B1220',
          secondary: '#425066',
          muted: '#64748B',
          border: '#E2E7EE',
        },
        wire: {
          bg: '#0A0F1A',
          surface: '#111827',
          elevated: '#162033',
          ink: '#EDF2FA',
          secondary: '#A7B5CA',
          muted: '#7B8BA3',
          border: '#1E293B',
        },
      },
    },
  },
  plugins: [],
}
