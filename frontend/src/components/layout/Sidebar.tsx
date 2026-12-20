import React from 'react';
import { NavLink } from 'react-router-dom';
import { Shield, LayoutDashboard, FolderGit2, Cpu, Database, FileText, Settings, Activity } from 'lucide-react';

export const Sidebar: React.FC = () => {
  const navItems = [
    { label: 'Dashboard', icon: LayoutDashboard, path: '/' },
    { label: 'Projects & Assets', icon: FolderGit2, path: '/projects' },
    { label: 'AI Security Workbench', icon: Cpu, path: '/workbench' },
    { label: 'RAG Knowledge Base', icon: Database, path: '/knowledge' },
    { label: 'Reports & Export', icon: FileText, path: '/reports' },
  ];

  return (
    <aside className="w-64 bg-slate-900 border-r border-slate-800 flex flex-col justify-between h-screen sticky top-0">
      <div>
        <div className="flex items-center gap-3 px-6 py-5 border-b border-slate-800">
          <div className="p-2 bg-cyan-500/10 rounded-lg border border-cyan-500/30">
            <Shield className="w-6 h-6 text-cyan-400" />
          </div>
          <div>
            <h1 className="font-bold text-slate-100 text-lg tracking-wide">ADAPT</h1>
            <p className="text-xs text-slate-400 font-mono">v1.0.0 • Enterprise</p>
          </div>
        </div>

        <nav className="p-4 space-y-1">
          {navItems.map((item) => (
            <NavLink
              key={item.path}
              to={item.path}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                  isActive
                    ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
                }`
              }
            >
              <item.icon className="w-4 h-4" />
              {item.label}
            </NavLink>
          ))}
        </nav>
      </div>

      <div className="p-4 border-t border-slate-800">
        <div className="flex items-center justify-between p-3 bg-slate-950/60 rounded-lg border border-slate-800">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-emerald-400 animate-pulse" />
            <span className="text-xs text-slate-300 font-medium">Qdrant / LLM Engine</span>
          </div>
          <span className="w-2 h-2 rounded-full bg-emerald-400"></span>
        </div>
      </div>
    </aside>
  );
};
