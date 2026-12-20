import React from 'react';
import { ShieldAlert, AlertTriangle, CheckCircle2, Cpu, ArrowUpRight } from 'lucide-react';
import { ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip, PieChart, Pie, Cell } from 'recharts';

const mockTrendData = [
  { name: 'Mon', critical: 4, high: 7, medium: 12 },
  { name: 'Tue', critical: 3, high: 9, medium: 15 },
  { name: 'Wed', critical: 2, high: 6, medium: 10 },
  { name: 'Thu', critical: 5, high: 8, medium: 14 },
  { name: 'Fri', critical: 1, high: 4, medium: 9 },
];

const mockSeverityData = [
  { name: 'Critical', value: 3, color: '#ef4444' },
  { name: 'High', value: 8, color: '#f97316' },
  { name: 'Medium', value: 14, color: '#eab308' },
  { name: 'Low', value: 22, color: '#3b82f6' },
];

export const Dashboard: React.FC = () => {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">Security Posture Dashboard</h1>
        <p className="text-xs text-slate-400">Real-time threat landscape, OWASP Top 10 coverage & AI analysis metrics</p>
      </div>

      {/* Top Metric Cards */}
      <div className="grid grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
          <div>
            <p className="text-xs text-slate-400">Total Vulnerabilities</p>
            <p className="text-2xl font-bold text-slate-100 mt-1">47</p>
            <span className="text-[10px] text-emerald-400 flex items-center gap-1 mt-1">
              -12% vs last scan
            </span>
          </div>
          <div className="p-3 bg-red-500/10 rounded-lg border border-red-500/20 text-red-400">
            <ShieldAlert className="w-5 h-5" />
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
          <div>
            <p className="text-xs text-slate-400">High Risk Assets</p>
            <p className="text-2xl font-bold text-slate-100 mt-1">12</p>
            <span className="text-[10px] text-amber-400 flex items-center gap-1 mt-1">
              3 Requires Immediate Triage
            </span>
          </div>
          <div className="p-3 bg-amber-500/10 rounded-lg border border-amber-500/20 text-amber-400">
            <AlertTriangle className="w-5 h-5" />
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
          <div>
            <p className="text-xs text-slate-400">OWASP Coverage</p>
            <p className="text-2xl font-bold text-slate-100 mt-1">94.2%</p>
            <span className="text-[10px] text-cyan-400 flex items-center gap-1 mt-1">
              10/10 Categories Verified
            </span>
          </div>
          <div className="p-3 bg-cyan-500/10 rounded-lg border border-cyan-500/20 text-cyan-400">
            <CheckCircle2 className="w-5 h-5" />
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
          <div>
            <p className="text-xs text-slate-400">AI Confidence Index</p>
            <p className="text-2xl font-bold text-slate-100 mt-1">96.8%</p>
            <span className="text-[10px] text-emerald-400 flex items-center gap-1 mt-1">
              Hybrid RAG + CrossEncoder
            </span>
          </div>
          <div className="p-3 bg-emerald-500/10 rounded-lg border border-emerald-500/20 text-emerald-400">
            <Cpu className="w-5 h-5" />
          </div>
        </div>
      </div>

      {/* Analytics Charts Grid */}
      <div className="grid grid-cols-3 gap-6">
        <div className="col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-slate-200">Vulnerability Detection Velocity</h3>
            <span className="text-xs text-cyan-400 cursor-pointer flex items-center gap-1">View Full Logs <ArrowUpRight className="w-3 h-3"/></span>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={mockTrendData}>
                <defs>
                  <linearGradient id="colorCritical" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.4}/>
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                  </linearGradient>
                  <linearGradient id="colorHigh" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f97316" stopOpacity={0.4}/>
                    <stop offset="95%" stopColor="#f97316" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px' }} />
                <Area type="monotone" dataKey="critical" stroke="#ef4444" fillOpacity={1} fill="url(#colorCritical)" />
                <Area type="monotone" dataKey="high" stroke="#f97316" fillOpacity={1} fill="url(#colorHigh)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-200 mb-4">Severity Distribution</h3>
          <div className="h-48 flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={mockSeverityData} innerRadius={55} outerRadius={75} paddingAngle={4} dataKey="value">
                  {mockSeverityData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-2 gap-2 mt-4">
            {mockSeverityData.map((item) => (
              <div key={item.name} className="flex items-center gap-2 text-xs">
                <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: item.color }}></span>
                <span className="text-slate-400">{item.name}:</span>
                <span className="font-semibold text-slate-200">{item.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
