import React, { useState, useEffect, useRef } from 'react';
import { 
  ShieldAlert, ShieldCheck, Activity, Search, AlertCircle, FileDown, 
  Trash2, UploadCloud, RefreshCw, BarChart2, CheckCircle, Clock, 
  ChevronRight, Download, Server, Key, Cpu, HelpCircle, FileText
} from 'lucide-react';
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer } from 'recharts';

interface ScanStats {
  totalScans: number;
  cleanScans: number;
  suspiciousScans: number;
  maliciousScans: number;
  pendingScans: number;
  averageRiskScore: number;
}

interface ScanTask {
  id: number;
  fileName: string;
  fileSize: number;
  fileType: string;
  md5Hash: string;
  sha256Hash: string;
  status: 'PENDING' | 'SCANNING' | 'COMPLETED' | 'FAILED';
  verdict: 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS' | 'PENDING';
  riskScore: number;
  createdAt: string;
  completedAt?: string;
  staticScanLog?: string;
  dynamicScanLog?: string;
  yaraScanLog?: string;
}

export default function App() {
  const [scans, setScans] = useState<ScanTask[]>([]);
  const [stats, setStats] = useState<ScanStats>({
    totalScans: 0,
    cleanScans: 0,
    suspiciousScans: 0,
    maliciousScans: 0,
    pendingScans: 0,
    averageRiskScore: 0
  });
  
  const [selectedScan, setSelectedScan] = useState<ScanTask | null>(null);
  const [isUploading, setIsUploading] = useState(false);
  const [dragActive, setDragActive] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [filterVerdict, setFilterVerdict] = useState<string>('ALL');

  const fileInputRef = useRef<HTMLInputElement>(null);

  // Fetch scans and statistics
  const fetchData = async () => {
    try {
      const scansRes = await fetch('/api/scans');
      if (scansRes.ok) {
        const scansData = await scansRes.json();
        // Sort newest first
        setScans(scansData.sort((a: ScanTask, b: ScanTask) => b.id - a.id));
      }
      
      const statsRes = await fetch('/api/scans/stats');
      if (statsRes.ok) {
        const statsData = await statsRes.json();
        setStats(statsData);
      }
    } catch (err) {
      console.error("Failed to fetch dashboard data:", err);
    }
  };

  useEffect(() => {
    fetchData();
    // Poll updates every 3 seconds to update scan statuses
    const interval = setInterval(fetchData, 3000);
    return () => clearInterval(interval);
  }, []);

  // Handle file upload
  const uploadFile = async (file: File) => {
    setIsUploading(true);
    const formData = new FormData();
    formData.append('file', file);

    try {
      const res = await fetch('/api/scans', {
        method: 'POST',
        body: formData,
      });

      if (res.ok) {
        await fetchData();
      } else {
        const errMsg = await res.text();
        alert("Upload failed: " + errMsg);
      }
    } catch (err) {
      alert("Error sending file to server");
    } finally {
      setIsUploading(false);
    }
  };

  const handleDrag = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === "dragenter" || e.type === "dragover") {
      setDragActive(true);
    } else if (e.type === "dragleave") {
      setDragActive(false);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);

    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      uploadFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      uploadFile(e.target.files[0]);
    }
  };

  const formatBytes = (bytes: number) => {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  const getVerdictBadge = (verdict: string) => {
    switch (verdict) {
      case 'CLEAN':
        return <span className="px-2.5 py-1 text-xs font-semibold rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 flex items-center gap-1.5 w-fit"><ShieldCheck className="w-3.5 h-3.5" /> Clean</span>;
      case 'SUSPICIOUS':
        return <span className="px-2.5 py-1 text-xs font-semibold rounded-full bg-amber-500/15 text-amber-400 border border-amber-500/30 flex items-center gap-1.5 w-fit"><AlertCircle className="w-3.5 h-3.5" /> Suspicious</span>;
      case 'MALICIOUS':
        return <span className="px-2.5 py-1 text-xs font-semibold rounded-full bg-rose-500/15 text-rose-400 border border-rose-500/30 flex items-center gap-1.5 w-fit"><ShieldAlert className="w-3.5 h-3.5" /> Malicious</span>;
      default:
        return <span className="px-2.5 py-1 text-xs font-semibold rounded-full bg-slate-500/15 text-slate-400 border border-slate-500/30 flex items-center gap-1.5 w-fit"><Clock className="w-3.5 h-3.5" /> Pending</span>;
    }
  };

  const getStatusBadge = (status: string) => {
    switch (status) {
      case 'PENDING':
        return <span className="text-xs text-slate-400 flex items-center gap-1"><Clock className="w-3 h-3" /> Queued</span>;
      case 'SCANNING':
        return <span className="text-xs text-purple-400 flex items-center gap-1 animate-pulse"><RefreshCw className="w-3 h-3 animate-spin" /> Scanning</span>;
      case 'COMPLETED':
        return <span className="text-xs text-emerald-400 flex items-center gap-1"><CheckCircle className="w-3 h-3" /> Completed</span>;
      default:
        return <span className="text-xs text-rose-400 flex items-center gap-1"><AlertCircle className="w-3 h-3" /> Failed</span>;
    }
  };

  // Filter scans
  const filteredScans = scans.filter(s => {
    const matchesSearch = s.fileName.toLowerCase().includes(searchQuery.toLowerCase()) || 
                          s.md5Hash.includes(searchQuery) || 
                          s.sha256Hash.includes(searchQuery);
    
    const matchesVerdict = filterVerdict === 'ALL' || s.verdict === filterVerdict;
    return matchesSearch && matchesVerdict;
  });

  // Prepare chart details
  const chartData = scans
    .filter(s => s.status === 'COMPLETED')
    .slice(0, 10)
    .reverse()
    .map((s, idx) => ({
      name: `Scan #${s.id}`,
      score: s.riskScore
    }));

  return (
    <div className="min-h-screen pb-16 px-4 md:px-8 max-w-7xl mx-auto">
      
      {/* Top Banner / Header */}
      <header className="flex flex-col md:flex-row md:items-center md:justify-between py-8 gap-4 border-b border-purple-900/20">
        <div>
          <h1 className="text-3xl font-extrabold tracking-tight bg-gradient-to-r from-purple-400 via-violet-400 to-indigo-400 bg-clip-text text-transparent flex items-center gap-3">
            <Activity className="w-8 h-8 text-purple-500" /> Distributed Sandbox File Analyzer
          </h1>
          <p className="text-sm text-slate-400 mt-1">Multi-stage Static, YARA & Dynamic Sandboxed strace system call validation pipeline</p>
        </div>
        <div className="flex items-center gap-3">
          <button 
            onClick={fetchData}
            className="flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg bg-slate-900 border border-purple-900/30 hover:border-purple-600/40 text-slate-300 hover:text-white transition-all duration-200"
          >
            <RefreshCw className="w-4 h-4" /> Refresh
          </button>
        </div>
      </header>

      {/* Grid: Stat Cards */}
      <section className="grid grid-cols-2 lg:grid-cols-5 gap-4 mt-8">
        <div className="p-5 rounded-xl bg-slate-950 border border-slate-900 shadow-xl flex flex-col justify-between">
          <span className="text-xs text-slate-400 font-medium uppercase tracking-wider">Total Scans</span>
          <span className="text-2xl font-bold mt-2 text-white">{stats.totalScans}</span>
        </div>
        <div className="p-5 rounded-xl bg-slate-950 border border-slate-900 shadow-xl flex flex-col justify-between">
          <span className="text-xs text-emerald-400 font-medium uppercase tracking-wider">Clean Files</span>
          <span className="text-2xl font-bold mt-2 text-emerald-400">{stats.cleanScans}</span>
        </div>
        <div className="p-5 rounded-xl bg-slate-950 border border-slate-900 shadow-xl flex flex-col justify-between">
          <span className="text-xs text-amber-400 font-medium uppercase tracking-wider">Suspicious</span>
          <span className="text-2xl font-bold mt-2 text-amber-400">{stats.suspiciousScans}</span>
        </div>
        <div className="p-5 rounded-xl bg-slate-950 border border-slate-900 shadow-xl flex flex-col justify-between">
          <span className="text-xs text-rose-400 font-medium uppercase tracking-wider">Malicious</span>
          <span className="text-2xl font-bold mt-2 text-rose-400">{stats.maliciousScans}</span>
        </div>
        <div className="p-5 rounded-xl bg-slate-950 border border-slate-900 shadow-xl flex flex-col justify-between col-span-2 lg:col-span-1">
          <span className="text-xs text-purple-400 font-medium uppercase tracking-wider">Average Threat Score</span>
          <span className="text-2xl font-bold mt-2 text-purple-400">{stats.averageRiskScore}%</span>
        </div>
      </section>

      {/* Main Content Area */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8 mt-8">
        
        {/* Left Column: Upload & Threat Chart */}
        <div className="lg:col-span-1 flex flex-col gap-8">
          
          {/* File Upload Section */}
          <div 
            onDragEnter={handleDrag}
            onDragOver={handleDrag}
            onDragLeave={handleDrag}
            onDrop={handleDrop}
            className={`p-6 rounded-2xl border-2 border-dashed transition-all duration-200 flex flex-col items-center justify-center text-center cursor-pointer min-h-[220px] ${
              dragActive 
                ? "border-purple-500 bg-purple-500/5" 
                : "border-slate-800 bg-slate-950 hover:border-slate-700"
            }`}
            onClick={() => fileInputRef.current?.click()}
          >
            <input 
              type="file"
              ref={fileInputRef}
              onChange={handleFileChange}
              className="hidden"
            />
            {isUploading ? (
              <div className="flex flex-col items-center gap-3">
                <RefreshCw className="w-10 h-10 text-purple-500 animate-spin" />
                <span className="text-sm font-semibold text-slate-300">Uploading payload for sandbox validation...</span>
              </div>
            ) : (
              <div className="flex flex-col items-center gap-3">
                <div className="p-4 rounded-full bg-slate-900 border border-slate-800 text-slate-400 group-hover:text-purple-400">
                  <UploadCloud className="w-10 h-10 text-purple-500" />
                </div>
                <div>
                  <span className="text-sm font-semibold text-slate-200 block">Drag & Drop file to analyze</span>
                  <span className="text-xs text-slate-400 block mt-1">Accepts binaries, scripts, documents, and archives up to 50MB</span>
                </div>
              </div>
            )}
          </div>

          {/* Threat Score Curve Chart */}
          <div className="p-5 rounded-2xl bg-slate-950 border border-slate-900 shadow-xl">
            <h3 className="text-sm font-semibold text-slate-200 mb-4 flex items-center gap-2">
              <BarChart2 className="w-4 h-4 text-purple-500" /> Threat Score History
            </h3>
            {chartData.length > 0 ? (
              <div className="h-44 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={chartData} margin={{ top: 5, right: 5, left: -25, bottom: 5 }}>
                    <defs>
                      <linearGradient id="colorScore" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#8b5cf6" stopOpacity={0.4}/>
                        <stop offset="95%" stopColor="#8b5cf6" stopOpacity={0}/>
                      </linearGradient>
                    </defs>
                    <XAxis dataKey="name" stroke="#64748b" fontSize={10} tickLine={false} />
                    <YAxis stroke="#64748b" fontSize={10} tickLine={false} domain={[0, 100]} />
                    <Tooltip 
                      contentStyle={{ backgroundColor: '#020617', borderColor: '#3b0764', borderRadius: '8px' }}
                      labelStyle={{ color: '#94a3b8', fontSize: 11 }}
                      itemStyle={{ color: '#c084fc', fontSize: 12 }}
                    />
                    <Area type="monotone" dataKey="score" stroke="#a78bfa" fillOpacity={1} fill="url(#colorScore)" strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <div className="h-44 flex items-center justify-center text-slate-500 text-xs">
                No completion data to plot
              </div>
            )}
          </div>

        </div>

        {/* Right Column: Scan History & Search */}
        <div className="lg:col-span-2 flex flex-col gap-6">
          
          {/* Filtering bar */}
          <div className="flex flex-col md:flex-row gap-4">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
              <input 
                type="text"
                placeholder="Search file, MD5, SHA-256..."
                value={searchQuery}
                onChange={e => setSearchQuery(e.target.value)}
                className="w-full pl-9 pr-4 py-2 rounded-lg bg-slate-950 border border-slate-900 focus:border-purple-600/40 text-sm text-slate-200 outline-none placeholder:text-slate-500"
              />
            </div>
            
            <div className="flex gap-2">
              {['ALL', 'CLEAN', 'SUSPICIOUS', 'MALICIOUS'].map((v) => (
                <button
                  key={v}
                  onClick={() => setFilterVerdict(v)}
                  className={`px-3 py-1.5 rounded-lg border text-xs font-semibold transition-all duration-150 ${
                    filterVerdict === v 
                      ? "bg-purple-950/45 border-purple-500/40 text-purple-400" 
                      : "bg-slate-950 border-slate-900 text-slate-400 hover:border-slate-700"
                  }`}
                >
                  {v}
                </button>
              ))}
            </div>
          </div>

          {/* History List */}
          <div className="rounded-2xl bg-slate-950 border border-slate-900 shadow-xl overflow-hidden">
            <div className="p-4 border-b border-slate-900 flex justify-between items-center">
              <span className="text-sm font-semibold text-slate-200">Analysis Queue History</span>
              <span className="text-xs text-slate-400 font-semibold">{filteredScans.length} found</span>
            </div>

            <div className="divide-y divide-slate-900 max-h-[500px] overflow-y-auto">
              {filteredScans.length > 0 ? (
                filteredScans.map(scan => (
                  <div 
                    key={scan.id}
                    onClick={() => setSelectedScan(scan)}
                    className="p-4 flex items-center justify-between hover:bg-purple-950/5 cursor-pointer transition-colors duration-150"
                  >
                    <div className="flex items-center gap-3.5 min-w-0 flex-1">
                      <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-400">
                        <FileText className="w-5 h-5 text-purple-500" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <span className="text-sm font-semibold text-slate-200 block truncate">{scan.fileName}</span>
                        <div className="flex items-center gap-3 text-xs text-slate-400 mt-1 flex-wrap">
                          <span>{formatBytes(scan.fileSize)}</span>
                          <span>•</span>
                          <span className="font-mono text-[10px]">{scan.sha256Hash.substring(0, 16)}...</span>
                          <span>•</span>
                          {getStatusBadge(scan.status)}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-3 ml-4">
                      {getVerdictBadge(scan.verdict)}
                      <ChevronRight className="w-4 h-4 text-slate-500" />
                    </div>
                  </div>
                ))
              ) : (
                <div className="p-10 text-center text-slate-500 text-sm">
                  No scan reports fit this search criteria
                </div>
              )}
            </div>
          </div>

        </div>

      </div>

      {/* Selected Scan Verdict Panel (Modal) */}
      {selectedScan && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-950 border border-slate-900 rounded-2xl w-full max-w-4xl max-h-[90vh] flex flex-col shadow-2xl overflow-hidden animate-in fade-in zoom-in-95 duration-200">
            
            {/* Modal Header */}
            <div className="p-5 border-b border-slate-900 flex justify-between items-start">
              <div>
                <h3 className="text-lg font-bold text-white flex items-center gap-2">
                  <FileText className="w-5 h-5 text-purple-500" /> Analysis Report Summary
                </h3>
                <span className="text-xs text-slate-400 mt-1 block">File: {selectedScan.fileName} (SHA256: {selectedScan.sha256Hash})</span>
              </div>
              <button 
                onClick={() => setSelectedScan(null)}
                className="p-1 rounded-lg bg-slate-900 text-slate-400 hover:text-white border border-slate-800"
              >
                ✕
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-6 overflow-y-auto flex-1 space-y-6">
              
              {/* Verdict banner */}
              <div className={`p-4 rounded-xl flex items-center justify-between border ${
                selectedScan.verdict === 'MALICIOUS' 
                  ? "bg-rose-500/10 border-rose-500/30 text-rose-400" 
                  : selectedScan.verdict === 'SUSPICIOUS' 
                    ? "bg-amber-500/10 border-amber-500/30 text-amber-400" 
                    : selectedScan.verdict === 'CLEAN'
                      ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
                      : "bg-slate-950 border-slate-900 text-slate-400"
              }`}>
                <div className="flex items-center gap-3">
                  {selectedScan.verdict === 'MALICIOUS' && <ShieldAlert className="w-8 h-8" />}
                  {selectedScan.verdict === 'SUSPICIOUS' && <AlertCircle className="w-8 h-8" />}
                  {selectedScan.verdict === 'CLEAN' && <ShieldCheck className="w-8 h-8" />}
                  {selectedScan.verdict === 'PENDING' && <Clock className="w-8 h-8 text-slate-400" />}
                  
                  <div>
                    <span className="text-xs font-bold uppercase tracking-wider block">Security Verdict Status</span>
                    <span className="text-xl font-black">{selectedScan.verdict} (Score: {selectedScan.riskScore}/100)</span>
                  </div>
                </div>

                {selectedScan.status === 'COMPLETED' && (
                  <a 
                    href={`/api/scans/${selectedScan.id}/pdf`}
                    download
                    className="flex items-center gap-2 px-4 py-2 rounded-lg bg-purple-600 hover:bg-purple-700 text-white font-semibold text-sm transition-all duration-150"
                  >
                    <Download className="w-4 h-4" /> Download PDF Report
                  </a>
                )}
              </div>

              {/* Hashes and Metadata */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="p-4 rounded-xl bg-slate-900/40 border border-slate-900">
                  <span className="text-xs text-slate-400 font-bold block mb-1">MD5 HASH</span>
                  <span className="font-mono text-xs text-slate-300">{selectedScan.md5Hash}</span>
                </div>
                <div className="p-4 rounded-xl bg-slate-900/40 border border-slate-900">
                  <span className="text-xs text-slate-400 font-bold block mb-1">SHA-256 HASH</span>
                  <span className="font-mono text-xs text-slate-300">{selectedScan.sha256Hash}</span>
                </div>
              </div>

              {/* Breakdown Details */}
              <div className="space-y-4">
                
                {/* 1. Static Scan */}
                <div className="p-4 rounded-xl border border-slate-900 bg-slate-900/20">
                  <span className="text-sm font-bold text-slate-300 flex items-center gap-2 mb-2">
                    <Key className="w-4 h-4 text-purple-400" /> Static Scan Findings
                  </span>
                  <pre className="text-xs text-slate-400 font-mono bg-slate-950 p-3 rounded-lg overflow-x-auto max-h-40">
                    {selectedScan.staticScanLog || "No logs recorded."}
                  </pre>
                </div>

                {/* 2. YARA Scan */}
                <div className="p-4 rounded-xl border border-slate-900 bg-slate-900/20">
                  <span className="text-sm font-bold text-slate-300 flex items-center gap-2 mb-2">
                    <Server className="w-4 h-4 text-purple-400" /> YARA Signature Analysis
                  </span>
                  <pre className="text-xs text-slate-400 font-mono bg-slate-950 p-3 rounded-lg overflow-x-auto max-h-40">
                    {selectedScan.yaraScanLog || "No logs recorded."}
                  </pre>
                </div>

                {/* 3. Dynamic Trace */}
                <div className="p-4 rounded-xl border border-slate-900 bg-slate-900/20">
                  <span className="text-sm font-bold text-slate-300 flex items-center gap-2 mb-2">
                    <Cpu className="w-4 h-4 text-purple-400" /> Sandboxed Runtime Call Logs (strace)
                  </span>
                  <pre className="text-xs text-slate-400 font-mono bg-slate-950 p-3 rounded-lg overflow-x-auto max-h-40">
                    {selectedScan.dynamicScanLog || "No logs recorded."}
                  </pre>
                </div>

              </div>

            </div>

            {/* Modal Footer */}
            <div className="p-4 border-t border-slate-900 bg-slate-950/60 flex justify-end">
              <button 
                onClick={() => setSelectedScan(null)}
                className="px-5 py-2 text-sm font-semibold rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800"
              >
                Close Summary
              </button>
            </div>

          </div>
        </div>
      )}

    </div>
  );
}
