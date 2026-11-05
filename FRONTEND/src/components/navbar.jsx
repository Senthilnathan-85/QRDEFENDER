import React from 'react';
import { ShieldAlert } from 'lucide-react';

export default function Navbar() {
  return (
    <header className="bg-slate-800 border-b border-slate-700 shadow-md">
      <div className="container mx-auto px-4 h-16 flex items-center">
        <div className="flex items-center space-x-3">
          <ShieldAlert className="h-8 w-8 text-blue-500" />
          <span className="text-xl font-bold tracking-wide text-white">
            PhishGuard <span className="text-blue-400 font-light">QR Scanner</span>
          </span>
        </div>
      </div>
    </header>
  );
}
