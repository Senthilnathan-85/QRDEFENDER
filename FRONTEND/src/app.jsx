import React, { useState } from 'react';
import Navbar from './components/navbar.jsx';
import ScannerComponent from './components/scannercomponent.jsx';
import ResultCard from './components/resultcard.jsx';

function App() {
  const [scanResult, setScanResult] = useState(null);

  return (
    <div className="min-h-screen bg-slate-900 text-slate-100 flex flex-col">
      <Navbar />

      <main className="flex-grow container mx-auto px-4 py-8 max-w-6xl space-y-8">
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
          <ScannerComponent onScanComplete={setScanResult} />

          <div className="flex flex-col justify-start">
            <ResultCard result={scanResult} />
          </div>
        </div>
      </main>
    </div>
  );
}

export default App;
