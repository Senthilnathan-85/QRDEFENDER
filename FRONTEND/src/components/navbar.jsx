import React from 'react';
import { Moon, Sun } from 'lucide-react';

export default function Navbar({ isDark, onToggleTheme }) {
  return (
    <header className="topbar">
      <div className="protection-status"><span className="online-dot" />Scanner ready</div>
      <button
        className="theme-toggle"
        type="button"
        onClick={onToggleTheme}
        aria-label={`Switch to ${isDark ? 'light' : 'dark'} theme`}
        aria-pressed={isDark}
      >
        {isDark ? <Sun size={16} /> : <Moon size={16} />}
        <span>{isDark ? 'Dark' : 'Light'}</span>
      </button>
    </header>
  );
}
