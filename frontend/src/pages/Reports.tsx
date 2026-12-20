import React, { useState, useEffect } from 'react';
import { FileText, Download, Code, AlertCircle, Loader2, Plus } from 'lucide-react';
import { Link } from 'react-router-dom';
import { api, Project } from '../services/api';

export const Reports: React.FC = () => {
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [downloading, setDownloading] = useState<string | null>(null);

  useEffect(() => {
    const loadProjects = async () => {
      try {
        const res = await api.get('/projects/');
        setProjects(res.data);
        if (res.data.length > 0) {
          setSelectedProjectId(res.data[0].id);
        }
      } catch (err: any) {
        console.error('Failed to load projects:', err);
      }
    };
    loadProjects();
  }, []);

  const handleDownloadReport = async (format: string, reportType: string) => {
    if (!selectedProjectId) {
      setError('Please select a project first to export reports.');
      return;
    }

    setDownloading(format + reportType);
    setError('');

    try {
      const res = await api.post('/reports/generate', {
        project_id: selectedProjectId,
        title: `${reportType === 'executive' ? 'Executive' : 'Technical'} Security Assessment`,
        report_type: reportType,
        format,
      });

      const selectedProject = projects.find((p) => p.id === selectedProjectId);
      const projName = selectedProject?.name.replace(/\s+/g, '_') || 'Project';

      const blob = new Blob([res.data.content], {
        type: format === 'markdown' ? 'text/markdown' : 'application/json',
      });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `ADAPT_${projName}_${reportType}_Report.${format === 'markdown' ? 'md' : 'json'}`;
      a.click();
      window.URL.revokeObjectURL(url);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to generate report. Make sure analysis findings exist.');
    } finally {
      setDownloading(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">Reports & Compliance Export</h1>
          <p className="text-xs text-slate-400 mt-1">
            Generate executive summaries, technical developer reports & OWASP/CWE mappings
          </p>
        </div>

        <div className="flex items-center gap-3">
          {projects.length > 0 ? (
            <select
              value={selectedProjectId}
              onChange={(e) => setSelectedProjectId(e.target.value)}
              className="bg-slate-900 border border-slate-700 text-xs text-slate-200 rounded-lg px-3 py-2 focus:outline-none focus:border-cyan-500 font-medium"
            >
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.target_environment})
                </option>
              ))}
            </select>
          ) : (
            <Link
              to="/projects"
              className="flex items-center gap-1.5 text-xs text-cyan-400 bg-cyan-500/10 border border-cyan-500/20 px-3 py-2 rounded-lg hover:bg-cyan-500/20 transition-colors"
            >
              <Plus className="w-3.5 h-3.5" />
              Create a Project First
            </Link>
          )}
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2 text-red-400 bg-red-500/10 border border-red-500/20 rounded-lg p-4 text-xs">
          <AlertCircle className="w-4 h-4 flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="p-3 bg-cyan-500/10 rounded-lg border border-cyan-500/20 text-cyan-400 w-fit">
            <FileText className="w-6 h-6" />
          </div>
          <div>
            <h3 className="text-base font-bold text-slate-100">Executive Summary</h3>
            <p className="text-xs text-slate-400 mt-1">
              High-level risk overview, trend metrics & compliance posture for leadership.
            </p>
          </div>
          <button
            onClick={() => handleDownloadReport('markdown', 'executive')}
            disabled={!selectedProjectId || downloading !== null}
            className="w-full flex items-center justify-center gap-2 bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-slate-200 font-semibold py-2 rounded-lg text-xs transition-colors"
          >
            {downloading === 'markdownexecutive' ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Download className="w-4 h-4" />
            )}
            Export Markdown (.md)
          </button>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="p-3 bg-blue-500/10 rounded-lg border border-blue-500/20 text-blue-400 w-fit">
            <Code className="w-6 h-6" />
          </div>
          <div>
            <h3 className="text-base font-bold text-slate-100">Technical Developer Report</h3>
            <p className="text-xs text-slate-400 mt-1">
              Detailed endpoint trace, payload inputs, CVSS breakdown, and actionable code fixes.
            </p>
          </div>
          <button
            onClick={() => handleDownloadReport('json', 'technical')}
            disabled={!selectedProjectId || downloading !== null}
            className="w-full flex items-center justify-center gap-2 bg-slate-800 hover:bg-slate-700 disabled:opacity-50 text-slate-200 font-semibold py-2 rounded-lg text-xs transition-colors"
          >
            {downloading === 'jsontechnical' ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Download className="w-4 h-4" />
            )}
            Export Raw JSON (.json)
          </button>
        </div>
      </div>
    </div>
  );
};
