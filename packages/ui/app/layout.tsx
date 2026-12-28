import type { Metadata } from 'next';
import { Bricolage_Grotesque, Inter, JetBrains_Mono } from 'next/font/google';
import { ThemeProvider } from 'next-themes';
import { AppChrome } from '@/components/layout/AppChrome';
import { InputModality } from '@/components/layout/InputModality';
import { SessionEndedBanner, SessionEndedDialog, SessionSWRConfig } from '@/components/layout/SessionEnded';
import { BrandLoaderProvider } from '@/components/brand/BrandLoaderProvider';
import { ToastProvider } from '@/components/ui/Toast';
import './globals.css';

const inter = Inter({ subsets: ['latin'], variable: '--font-inter' });
const jetbrainsMono = JetBrains_Mono({
  subsets: ['latin'],
  variable: '--font-jetbrains-mono',
});
// Headings and the wordmark.
const bricolage = Bricolage_Grotesque({
  subsets: ['latin'],
  variable: '--font-display',
});

export const metadata: Metadata = {
  title: 'Pactra',
  description: 'Agent action approval gateway',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      suppressHydrationWarning
      className={`${inter.variable} ${jetbrainsMono.variable} ${bricolage.variable}`}
    >
      <body className="bg-canvas text-fg font-sans antialiased">
        <InputModality />
        <ThemeProvider attribute="class" defaultTheme="system" enableSystem>
          <BrandLoaderProvider>
            <SessionSWRConfig>
            <ToastProvider>
              <a
                href="#main"
                className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[70] focus:rounded-md focus:bg-surface focus:px-4 focus:py-2 focus:text-sm focus:text-fg focus:ring-2 focus:ring-focus"
              >
                Skip to content
              </a>
              <div className="min-h-screen lg:flex">
                <AppChrome />
                <main id="main" tabIndex={-1} className="min-w-0 flex-1 focus:outline-none">
                  <SessionEndedBanner />
                  {children}
                </main>
              </div>
              <SessionEndedDialog />
            </ToastProvider>
            </SessionSWRConfig>
          </BrandLoaderProvider>
        </ThemeProvider>
      </body>
    </html>
  );
}
