import { useEffect } from 'react';
import { useRouter } from 'next/navigation';

export function useKeyboardNav() {
  const router = useRouter();
  
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      const activeTag = document.activeElement ? document.activeElement.tagName.toLowerCase() : '';
      if (activeTag === 'input' || activeTag === 'textarea' || activeTag === 'select') return;

      if (e.key >= '1' && e.key <= '8') {
        e.preventDefault();
        const screenPaths = [
          '/dashboard',
          '/alerts',
          '/incidents',
          '/investigations',
          '/threat-intelligence',
          '/assets',
          '/reports',
          '/settings'
        ];
        const path = screenPaths[parseInt(e.key) - 1];
        if (path) {
          router.push(path);
          showToastHUD(`CONSOLE_NAV: Teleporting to ${path.substring(1).toUpperCase()} [Channel: 0${e.key}]`);
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [router]);

  function showToastHUD(message: string) {
    let hud = document.getElementById('soc-hud-toast');
    if (!hud) {
      hud = document.createElement('div');
      hud.id = 'soc-hud-toast';
      hud.style.position = 'fixed';
      hud.style.bottom = '24px';
      hud.style.right = '24px';
      hud.style.backgroundColor = 'rgba(10, 12, 16, 0.95)';
      hud.style.border = '1px solid var(--color-primary)';
      hud.style.borderRadius = '4px';
      hud.style.padding = '10px 18px';
      hud.style.color = 'var(--color-primary)';
      hud.style.fontFamily = 'var(--font-mono)';
      hud.style.fontSize = '11px';
      hud.style.zIndex = 9999;
      hud.style.pointerEvents = 'none';
      hud.style.boxShadow = '0px 8px 32px rgba(0, 0, 0, 0.5)';
      hud.style.transition = 'opacity 0.2s ease-in-out';
      document.body.appendChild(hud);
    }
    hud.textContent = message;
    hud.style.opacity = '1';
    
    const w = window as any;
    if (w.toastTimeout) clearTimeout(w.toastTimeout);
    w.toastTimeout = setTimeout(() => {
      hud.style.opacity = '0';
    }, 1800);
  }
}
