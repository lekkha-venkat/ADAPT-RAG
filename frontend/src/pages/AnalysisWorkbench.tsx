import React, { useState, useEffect } from 'react';
import { useLocation, Link } from 'react-router-dom';
import {
  Sparkles, Terminal, Cpu, AlertCircle, ShieldAlert, CheckCircle2,
  Globe, Plus, Download, Loader2, Settings, Layers, FileCode,
  Smartphone, Monitor, Eye, Play, FileSpreadsheet, RefreshCw
} from 'lucide-react';
import { api, Finding, Project, CrawlJob, CrawledPage } from '../services/api';

export const AnalysisWorkbench: React.FC = () => {
  const location = useLocation();
  const initialProjectId = (location.state as any)?.projectId || '';

  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>(initialProjectId);
  const [selectedLLM, setSelectedLLM] = useState('gemini');
  const [analyzing, setAnalyzing] = useState(false);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loadingFindings, setLoadingFindings] = useState(false);
  const [error, setError] = useState('');
  const [reasoningTraces, setReasoningTraces] = useState<string[]>([]);
  const [exporting, setExporting] = useState(false);

  // Advanced Crawler State
  const [showConfigModal, setShowConfigModal] = useState(false);
  const [maxDepth, setMaxDepth] = useState(3);
  const [maxPages, setMaxPages] = useState(25);
  const [useJsRendering, setUseJsRendering] = useState(false);
  const [deviceEmulation, setDeviceEmulation] = useState('desktop');
  const [proxyUrl, setProxyUrl] = useState('');
  const [authToken, setAuthToken] = useState('');
  const [honorRobotsTxt, setHonorRobotsTxt] = useState(true);

  // Crawl Job & Pages Details
  const [activeTab, setActiveTab] = useState<'findings' | 'pages' | 'history'>('findings');
  const [crawlJobs, setCrawlJobs] = useState<CrawlJob[]>([]);
  const [selectedJob, setSelectedJob] = useState<CrawlJob | null>(null);

  // Load Projects on Mount
  useEffect(() => {
    const loadProjects = async () => {
      try {
        const res = await api.get('/projects/');
        setProjects(res.data);
        if (!selectedProjectId && res.data.length > 0) {
          setSelectedProjectId(res.data[0].id);
        }
      } catch (err: any) {
        console.error('Failed to load projects:', err);
      }
    };
    loadProjects();
  }, []);

  // Fetch Findings & Crawl History when selected project changes
  useEffect(() => {
    if (!selectedProjectId) {
      setFindings([]);
      setCrawlJobs([]);
      return;
    }

    const loadData = async () => {
      setLoadingFindings(true);
      setError('');
      try {
        const [findingsRes, jobsRes] = await Promise.all([
          api.get(`/analysis/findings/${selectedProjectId}`),
          api.get(`/crawler/jobs/project/${selectedProjectId}`).catch(() => ({ data: [] })),
        ]);
        setFindings(findingsRes.data);
        setCrawlJobs(jobsRes.data);
        if (jobsRes.data.length > 0) {
          setSelectedJob(jobsRes.data[0]);
        }
      } catch (err: any) {
        console.error('Failed to load project audit data:', err);
      } finally {
        setLoadingFindings(false);
      }
    };

    loadData();
  }, [selectedProjectId]);

  const handleRunAnalysis = async () => {
    if (!selectedProjectId) {
      setError('Please select a project target first.');
      return;
    }

    setAnalyzing(true);
    setError('');
    setReasoningTraces([
      `🌐 Launching Advanced Crawler (Engine: ${useJsRendering ? 'Playwright JS Render' : 'Async Concurrent HTTPX'})...`,
      `⚙️ Config: Depth=${maxDepth}, MaxPages=${maxPages}, Device=${deviceEmulation}, RobotsPolicy=${honorRobotsTxt}...`,
      '🔍 Probing API routes & sensitive endpoint exposures in parallel...',
      '🛡️ Inspecting HTTP Security Headers (HSTS, CSP, X-Frame-Options, CORS)...',
      '🧬 Querying Qdrant Vector Knowledge Base for matching CVEs & CWE patterns...',
      '🤖 Running AI Security Threat Modeler & OWASP Top 10 evaluator...',
      '📊 Synthesizing remediation blueprints & CVSS risk calculations...',
    ]);

    try {
      // 1. Trigger Advanced Crawl Job
      const targetProj = projects.find((p) => p.id === selectedProjectId);
      let targetUrl = targetProj?.name || '';
      if (targetProj?.description && targetProj.description.includes('Target URL:')) {
        const match = targetProj.description.match(/https?:\/\/[^\s,;]+/);
        if (match) targetUrl = match[0];
      }

      if (targetUrl) {
        await api.post('/crawler/start', {
          project_id: selectedProjectId,
          target_url: targetUrl,
          max_depth: maxDepth,
          max_pages: maxPages,
          use_js_rendering: useJsRendering,
          device_emulation: deviceEmulation,
          proxy_url: proxyUrl || undefined,
          honor_robots_txt: honorRobotsTxt,
          auth_bearer_token: authToken || undefined,
        }).catch((e) => console.log('Crawler background notice:', e));
      }

      // 2. Run Security Analysis Engine
      const res = await api.post(
        '/analysis/run',
        {
          project_id: selectedProjectId,
          llm_provider: selectedLLM,
          owasp_top10_focus: true,
          cwe_check: true,
        },
        { timeout: 90000 }
      );
      setFindings(res.data);
      setReasoningTraces((prev) => [
        ...prev,
        `✓ Analysis complete! Recorded ${res.data.length} security findings.`,
      ]);

      // Refresh Crawl Jobs
      const jobsRes = await api.get(`/crawler/jobs/project/${selectedProjectId}`).catch(() => ({ data: [] }));
      setCrawlJobs(jobsRes.data);
      if (jobsRes.data.length > 0) setSelectedJob(jobsRes.data[0]);

    } catch (err: any) {
      console.error('Analysis error:', err);
      try {
        const savedRes = await api.get(`/analysis/findings/${selectedProjectId}`);
        if (savedRes.data.length > 0) {
          setFindings(savedRes.data);
          setReasoningTraces((prev) => [
            ...prev,
            `✓ Recovered ${savedRes.data.length} security findings from storage.`,
          ]);
        } else {
          setError(err?.response?.data?.detail || 'Failed to complete AI security analysis');
          setReasoningTraces((prev) => [...prev, '✕ Analysis encountered an error.']);
        }
      } catch {
        setError(err?.response?.data?.detail || 'Failed to complete AI security analysis');
        setReasoningTraces((prev) => [...prev, '✕ Analysis encountered an error.']);
      }
    } finally {
      setAnalyzing(false);
    }
  };

  const handleQuickExport = async () => {
    if (!selectedProjectId) return;
    setExporting(true);
    try {
      const res = await api.post('/reports/generate', {
        project_id: selectedProjectId,
        title: 'Security Assessment Report',
        report_type: 'executive',
        format: 'markdown',
      });
      const blob = new Blob([res.data.content], { type: 'text/markdown' });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `ADAPT_Security_Report_${selectedProject?.name.replace(/\s+/g, '_') || 'target'}.md`;
      a.click();
      window.URL.revokeObjectURL(url);
    } catch (err: any) {
      setError('Failed to generate report. Make sure findings exist.');
    } finally {
      setExporting(false);
    }
  };

  const handleExportCrawlJob = async (jobId: string, format: 'json' | 'csv') => {
    try {
      const res = await api.get(`/crawler/jobs/${jobId}/export?format=${format}`, {
        responseType: 'blob',
      });
      const blob = new Blob([res.data], { type: format === 'json' ? 'application/json' : 'text/csv' });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `crawl_export_${jobId.slice(0, 8)}.${format}`;
      a.click();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      alert('Failed to export crawl data.');
    }
  };

  const selectedProject = projects.find((p) => p.id === selectedProjectId);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">AI Security Analysis Workbench</h1>
          <p className="text-xs text-slate-400 mt-1">
            Advanced Multi-Page Web Crawler, JS Rendering, OWASP Top 10 threat modeling & automated code fixes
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
              Add Target Website First
            </Link>
          )}

          <select
            value={selectedLLM}
            onChange={(e) => setSelectedLLM(e.target.value)}
            className="bg-slate-900 border border-slate-700 text-xs text-slate-200 rounded-lg px-3 py-2 focus:outline-none focus:border-cyan-500 font-medium"
          >
            <option value="gemini">Google Gemini 1.5 Pro</option>
            <option value="openai">OpenAI GPT-4o</option>
            <option value="anthropic">Anthropic Claude 3.5 Sonnet</option>
          </select>

          <button
            onClick={() => setShowConfigModal(true)}
            className="flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 px-3 py-2 rounded-lg text-xs border border-slate-700 transition-colors"
            title="Advanced Crawler Settings"
          >
            <Settings className="w-4 h-4 text-cyan-400" />
            Crawler Config
          </button>

          <button
            onClick={handleRunAnalysis}
            disabled={analyzing || !selectedProjectId}
            className="flex items-center gap-2 bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 font-bold px-4 py-2 rounded-lg text-xs transition-all shadow-lg shadow-cyan-500/20 disabled:opacity-50"
          >
            {analyzing ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                Crawling & Analyzing...
              </>
            ) : (
              <>
                <Sparkles className="w-4 h-4" />
                Run Web Crawler & AI Audit
              </>
            )}
          </button>
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2 text-red-400 bg-red-500/10 border border-red-500/20 rounded-lg p-4 text-xs">
          <AlertCircle className="w-4 h-4 flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Target Banner & Tab Navigation */}
      {selectedProject && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="p-2.5 bg-cyan-500/10 border border-cyan-500/20 rounded-lg text-cyan-400">
                <Globe className="w-5 h-5" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-sm font-bold text-slate-200">{selectedProject.name}</span>
                  <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-950 text-cyan-400 border border-slate-800 uppercase">
                    {selectedProject.target_environment}
                  </span>
                  <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-950 text-slate-400 border border-slate-800">
                    Depth: {maxDepth} | MaxPages: {maxPages} | JS: {useJsRendering ? 'ON' : 'OFF'}
                  </span>
                </div>
                <p className="text-xs text-slate-400 mt-0.5">
                  {selectedProject.description || 'Target registered for automated security assessment'}
                </p>
              </div>
            </div>

            {findings.length > 0 && (
              <button
                onClick={handleQuickExport}
                disabled={exporting}
                className="flex items-center gap-1.5 text-xs font-semibold text-slate-300 bg-slate-800 hover:bg-slate-700 px-3 py-1.5 rounded-lg border border-slate-700 transition-colors"
              >
                {exporting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Download className="w-3.5 h-3.5 text-cyan-400" />}
                Export Report (.md)
              </button>
            )}
          </div>

          {/* Sub Navigation Tabs */}
          <div className="flex items-center gap-2 border-t border-slate-800/80 pt-3">
            <button
              onClick={() => setActiveTab('findings')}
              className={`flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg transition-colors ${
                activeTab === 'findings' ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              Security Findings ({findings.length})
            </button>

            <button
              onClick={() => setActiveTab('pages')}
              className={`flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg transition-colors ${
                activeTab === 'pages' ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Layers className="w-3.5 h-3.5" />
              Discovered Pages & Network ({selectedJob?.pages?.length || 0})
            </button>

            <button
              onClick={() => setActiveTab('history')}
              className={`flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg transition-colors ${
                activeTab === 'history' ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Crawl Job History ({crawlJobs.length})
            </button>
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <div className="grid grid-cols-3 gap-6">
        <div className="col-span-2 space-y-4">
          {activeTab === 'findings' && (
            <>
              {loadingFindings ? (
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-12 text-center text-slate-400 text-xs">
                  <Loader2 className="w-6 h-6 text-cyan-400 animate-spin mx-auto mb-2" />
                  Loading security audit results...
                </div>
              ) : findings.length === 0 ? (
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-12 text-center">
                  <Terminal className="w-8 h-8 text-slate-600 mx-auto mb-3" />
                  <p className="text-sm font-medium text-slate-400">No security audit executed yet</p>
                  <p className="text-xs text-slate-500 mt-1">
                    Click "Run Web Crawler & AI Audit" above to crawl this website and perform vulnerability analysis.
                  </p>
                </div>
              ) : (
                findings.map((f) => (
                  <div
                    key={f.id}
                    className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3 hover:border-slate-700 transition-all"
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span
                          className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                            f.severity === 'critical'
                              ? 'bg-red-500/10 text-red-400 border border-red-500/30'
                              : f.severity === 'high'
                              ? 'bg-orange-500/10 text-orange-400 border border-orange-500/30'
                              : f.severity === 'medium'
                              ? 'bg-amber-500/10 text-amber-400 border border-amber-500/30'
                              : 'bg-blue-500/10 text-blue-400 border border-blue-500/30'
                          }`}
                        >
                          {f.severity} ({f.cvss_score?.toFixed(1) || '0.0'})
                        </span>
                        {f.cwe_id && (
                          <span className="text-xs font-mono text-cyan-400 bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                            {f.cwe_id}
                          </span>
                        )}
                        {f.owasp_category && (
                          <span className="text-xs text-slate-400 font-mono">{f.owasp_category}</span>
                        )}
                        {f.affected_endpoint && (
                          <span className="text-xs text-slate-400 font-mono bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                            Path: {f.affected_endpoint}
                          </span>
                        )}
                      </div>
                      {f.confidence_score && (
                        <span className="text-[10px] text-emerald-400 font-mono">
                          Confidence: {(f.confidence_score * 100).toFixed(0)}%
                        </span>
                      )}
                    </div>

                    <h4 className="text-base font-bold text-slate-100">{f.title}</h4>
                    <p className="text-xs text-slate-300 leading-relaxed">{f.description}</p>

                    {f.remediation && (
                      <div className="bg-slate-950 p-3 rounded-lg border border-slate-800/80 font-mono text-xs text-slate-300">
                        <span className="text-cyan-400 font-semibold">Recommended Remediation:</span>
                        <p className="mt-1 text-slate-400 leading-relaxed">{f.remediation}</p>
                      </div>
                    )}
                  </div>
                ))
              )}
            </>
          )}

          {activeTab === 'pages' && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <h3 className="text-sm font-semibold text-slate-200">Discovered Pages & Category Audit</h3>
                {selectedJob && (
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => handleExportCrawlJob(selectedJob.id, 'json')}
                      className="text-xs text-cyan-400 bg-slate-950 px-2.5 py-1 rounded border border-slate-800 hover:border-cyan-500/40"
                    >
                      Export JSON
                    </button>
                    <button
                      onClick={() => handleExportCrawlJob(selectedJob.id, 'csv')}
                      className="text-xs text-cyan-400 bg-slate-950 px-2.5 py-1 rounded border border-slate-800 hover:border-cyan-500/40"
                    >
                      Export CSV
                    </button>
                  </div>
                )}
              </div>

              {!selectedJob?.pages || selectedJob.pages.length === 0 ? (
                <p className="text-xs text-slate-500 text-center py-8">
                  No page crawl records found. Run the crawler to discover pages.
                </p>
              ) : (
                <div className="space-y-3">
                  {selectedJob.pages.map((p) => (
                    <div key={p.id} className="bg-slate-950 p-3.5 rounded-lg border border-slate-800/80 space-y-2">
                      <div className="flex items-center justify-between text-xs">
                        <div className="flex items-center gap-2">
                          <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                            HTTP {p.status_code}
                          </span>
                          <span className="font-semibold text-slate-200">{p.page_title || p.path}</span>
                        </div>
                        <span className="text-[10px] font-mono text-cyan-400">{p.page_category || 'Webpage'}</span>
                      </div>

                      <p className="text-[11px] font-mono text-slate-400 truncate">{p.url}</p>

                      <div className="flex items-center justify-between text-[10px] text-slate-500 font-mono">
                        <span>Load time: {p.load_time_ms}ms</span>
                        <span>Links Discovered: {p.extracted_links?.length || 0}</span>
                        <span>Duplicate: {p.is_duplicate ? 'Yes' : 'No'}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {activeTab === 'history' && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
              <h3 className="text-sm font-semibold text-slate-200 border-b border-slate-800 pb-3">Crawl Job History</h3>
              {crawlJobs.length === 0 ? (
                <p className="text-xs text-slate-500 text-center py-8">No prior crawl jobs recorded for this project.</p>
              ) : (
                <div className="space-y-3">
                  {crawlJobs.map((job) => (
                    <div
                      key={job.id}
                      onClick={() => setSelectedJob(job)}
                      className={`p-4 rounded-xl border transition-all cursor-pointer ${
                        selectedJob?.id === job.id ? 'bg-slate-950 border-cyan-500/50' : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-center justify-between text-xs mb-1">
                        <span className="font-bold text-slate-200">{job.target_url}</span>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase ${
                            job.status === 'completed'
                              ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                              : 'bg-red-500/10 text-red-400 border border-red-500/20'
                          }`}
                        >
                          {job.status}
                        </span>
                      </div>
                      <div className="flex items-center gap-4 text-[10px] text-slate-400 font-mono">
                        <span>Pages: {job.pages_crawled}</span>
                        <span>Endpoints: {job.endpoints_found}</span>
                        <span>Findings: {job.findings_count}</span>
                        <span>Date: {new Date(job.created_at).toLocaleString()}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Live RAG Reasoning & Activity Trace */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 h-fit">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-semibold text-slate-200">AI & Crawler Reasoning Trace</h3>
            <span
              className={`w-2 h-2 rounded-full ${
                analyzing ? 'bg-cyan-400 animate-pulse' : 'bg-emerald-400'
              }`}
            />
          </div>

          <div className="space-y-3 text-xs font-mono">
            {reasoningTraces.length === 0 ? (
              <p className="text-slate-500 text-[11px]">
                Reasoning steps and advanced crawler activity will stream here during execution.
              </p>
            ) : (
              reasoningTraces.map((trace, idx) => (
                <div key={idx} className="flex gap-2 text-slate-300">
                  <span className="text-cyan-400 font-bold">[{idx + 1}]</span>
                  <span>{trace}</span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Advanced Crawler Configuration Modal */}
      {showConfigModal && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 w-full max-w-lg shadow-2xl space-y-5 animate-in fade-in zoom-in-95 duration-150">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Settings className="w-5 h-5 text-cyan-400" />
                <h3 className="text-lg font-bold text-slate-100">Advanced Crawler Settings</h3>
              </div>
              <button
                onClick={() => setShowConfigModal(false)}
                className="text-slate-400 hover:text-slate-200 transition-colors"
              >
                ✕
              </button>
            </div>

            <div className="space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block font-medium text-slate-300 mb-1">Max Crawl Depth (1-10)</label>
                  <input
                    type="number"
                    min={1}
                    max={10}
                    value={maxDepth}
                    onChange={(e) => setMaxDepth(parseInt(e.target.value) || 3)}
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div>
                  <label className="block font-medium text-slate-300 mb-1">Max Pages (5-200)</label>
                  <input
                    type="number"
                    min={5}
                    max={200}
                    value={maxPages}
                    onChange={(e) => setMaxPages(parseInt(e.target.value) || 25)}
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block font-medium text-slate-300 mb-1">Device Emulation</label>
                  <select
                    value={deviceEmulation}
                    onChange={(e) => setDeviceEmulation(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="desktop">Desktop Chrome (1920x1080)</option>
                    <option value="mobile">Mobile iPhone (375x812)</option>
                    <option value="bot">Custom Security Scanner Bot</option>
                  </select>
                </div>

                <div className="flex items-center justify-between pt-5">
                  <span className="font-medium text-slate-300">JavaScript Rendering</span>
                  <input
                    type="checkbox"
                    checked={useJsRendering}
                    onChange={(e) => setUseJsRendering(e.target.checked)}
                    className="w-4 h-4 accent-cyan-500 rounded"
                  />
                </div>
              </div>

              <div>
                <label className="block font-medium text-slate-300 mb-1">Bearer Authentication Token (Optional)</label>
                <input
                  type="text"
                  value={authToken}
                  onChange={(e) => setAuthToken(e.target.value)}
                  placeholder="eyJhbGciOiJIUzI1Ni..."
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500 font-mono text-[11px]"
                />
              </div>

              <div>
                <label className="block font-medium text-slate-300 mb-1">Proxy Server URL (Optional)</label>
                <input
                  type="text"
                  value={proxyUrl}
                  onChange={(e) => setProxyUrl(e.target.value)}
                  placeholder="http://proxy.example.com:8080"
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-slate-100 focus:outline-none focus:border-cyan-500 font-mono text-[11px]"
                />
              </div>

              <div className="flex items-center justify-between pt-2">
                <span className="font-medium text-slate-300">Honor robots.txt Policy</span>
                <input
                  type="checkbox"
                  checked={honorRobotsTxt}
                  onChange={(e) => setHonorRobotsTxt(e.target.checked)}
                  className="w-4 h-4 accent-cyan-500 rounded"
                />
              </div>
            </div>

            <div className="flex items-center justify-end gap-3 pt-3 border-t border-slate-800">
              <button
                type="button"
                onClick={() => setShowConfigModal(false)}
                className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold px-4 py-2 rounded-lg text-xs transition-all"
              >
                Save & Apply Settings
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
