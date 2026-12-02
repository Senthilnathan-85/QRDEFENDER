import React from 'react';
import { Moon, Sun } from 'lucide-react';

export default function Navbar({ isDark, onToggleTheme }) {
  return (
    <header className="topbar">
      <div className="topbar-actions" role="group" aria-label="Scanner status and display settings">
        <div className="protection-status" role="status"><span className="online-dot" />Scanner ready</div>
        <button
          className="theme-toggle"
          type="button"
          onClick={onToggleTheme}
          aria-label={`Switch to ${isDark ? 'light' : 'dark'} theme`}
          aria-pressed={isDark}
        >
          <span className="theme-toggle-icon" aria-hidden="true">
            {isDark ? <Sun size={16} /> : <Moon size={16} />}
          </span>
          <span>{isDark ? 'Light mode' : 'Dark mode'}</span>
        </button>
      </div>
    </header>
  );
}
