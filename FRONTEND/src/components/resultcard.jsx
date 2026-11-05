import React from 'react';
import { QrCode } from 'lucide-react';

export default function ResultCard({ result }) {
  if (!result) {
    return (
      <div className="bg-slate-800 border border-slate-700 rounded-xl p-6 shadow h-full flex flex-col items-center justify-center text-center text-slate-500">
        <QrCode className="h-12 w-12 mb-3 stroke-1" />
        <p>Decode a QR code image to see its contents.</p>
      </div>
    );
  }

  return (
    <div className="bg-slate-800 border border-slate-700 rounded-xl p-6 shadow space-y-4">
      <h2 className="text-lg font-semibold text-white">Decoded QR Code</h2>
      <div>
        <span className="text-xs text-slate-400 uppercase tracking-wider">Format</span>
        <p className="text-sm text-slate-200 mt-1">{result.type}</p>
      </div>
      <div>
        <span className="text-xs text-slate-400 uppercase tracking-wider">Contents</span>
        <p className="text-sm font-mono bg-slate-900 p-3 rounded-lg border border-slate-700 text-blue-400 break-all mt-1">
          {result.data}
        </p>
      </div>
    </div>
  );
}
