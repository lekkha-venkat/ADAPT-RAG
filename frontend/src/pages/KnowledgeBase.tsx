import React, { useState } from 'react';
import { Search, Database, Shield, AlertTriangle, ExternalLink } from 'lucide-react';
import { api, KnowledgeResult } from '../services/api';

const severityColor = (score: number) => {
  if (score >= 9.0) return 'text-red-400 bg-red-500/10 border-red-500/20';
  if (score >= 7.0) return 'text-orange-400 bg-orange-500/10 border-orange-500/20';
  if (score >= 4.0) return 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20';
  return 'text-blue-400 bg-blue-500/10 border-blue-500/20';
};

const severityLabel = (score: number) => {
  if (score >= 9.0) return 'CRITICAL';
  if (score >= 7.0) return 'HIGH';
  if (score >= 4.0) return 'MEDIUM';
  return 'LOW';
};

export const KnowledgeBase: React.FC = () => {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<KnowledgeResult[]>([]);
  const [searching, setSearching] = useState(false);
  const [searched, setSearched] = useState(false);
  const [minCvss, setMinCvss] = useState('');
  const [cweFilter, setCweFilter] = useState('');
  const [searchError, setSearchError] = useState('');

  const handleSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!query.trim()) return;
    setSearching(true);
    setSearched(false);
    setSearchError('');
    try {
      const body: any = { query: query.trim(), top_k: 10 };
      if (minCvss) body.min_cvss = parseFloat(minCvss);
      if (cweFilter) body.cwe_filter = cweFilter;
      const res = await api.post('/rag/search', body);
      setResults(res.data);
      setSearched(true);
    } catch (err: any) {
      console.error('Search failed:', err);
      setSearchError(err?.response?.data?.detail || 'Search failed. Make sure CVE dataset has been ingested into Qdrant.');
    } finally {
      setSearching(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">RAG Knowledge Base</h1>
          <p className="text-xs text-slate-400 mt-1">
            Semantic search over <span className="text-cyan-400 font-semibold">10,800+ CVEs</span> using BAAI/bge-small-en-v1.5 embeddings via Qdrant
          </p>
        </div>
        <div className="flex items-center gap-2 px-3 py-1.5 bg-emerald-500/10 border border-emerald-500/20 rounded-lg text-xs text-emerald-400">
          <Database className="w-3.5 h-3.5" />
          <span>Qdrant Connected</span>
        </div>
      </div>

      {/* Search form */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
        <form onSubmit={handleSearch} className="flex gap-2">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search CVEs — try 'SQL injection RCE', 'CVE-2021-44228', 'memory corruption kernel'..."
              className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-10 pr-4 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500/20 transition-all"
            />
          </div>
          <button
            type="submit"
            disabled={searching || !query.trim()}
            className="bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 disabled:cursor-not-allowed text-slate-950 font-bold px-5 py-2.5 rounded-lg text-sm transition-all shadow-lg shadow-cyan-500/20"
          >
            {searching ? 'Searching...' : 'Search'}
          </button>
        </form>

        {/* Filters */}
        <div className="flex items-center gap-3 pt-1">
          <span className="text-xs text-slate-500">Filters:</span>
          <div className="relative">
            <input
              type="number"
              min="0"
              max="10"
              step="0.1"
              value={minCvss}
              onChange={(e) => setMinCvss(e.target.value)}
              placeholder="Min CVSS (0-10)"
              className="bg-slate-950/60 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-300 placeholder-slate-600 focus:outline-none focus:border-cyan-500 w-36 transition-all"
            />
          </div>
          <input
            type="text"
            value={cweFilter}
            onChange={(e) => setCweFilter(e.target.value)}
            placeholder="CWE ID (e.g. CWE-79)"
            className="bg-slate-950/60 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-300 placeholder-slate-600 focus:outline-none focus:border-cyan-500 w-40 transition-all"
          />
        </div>
      </div>

      {searchError && (
        <div className="flex items-center gap-2 text-red-400 bg-red-500/10 border border-red-500/20 rounded-lg p-4 text-xs">
          <AlertTriangle className="w-4 h-4 flex-shrink-0" />
          <span>{searchError}</span>
        </div>
      )}

      {/* Results */}
      {searching && (
        <div className="flex items-center justify-center py-16">
          <div className="text-center space-y-3">
            <div className="w-10 h-10 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin mx-auto" />
            <p className="text-sm text-slate-400">Embedding query & searching Qdrant...</p>
          </div>
        </div>
      )}

      {!searching && searched && results.length === 0 && (
        <div className="text-center py-16 text-slate-500">
          <Shield className="w-10 h-10 mx-auto mb-3 opacity-30" />
          <p className="text-sm">No CVEs found matching your query.</p>
          <p className="text-xs mt-1">Try different keywords or lower the CVSS threshold.</p>
        </div>
      )}

      {!searching && results.length > 0 && (
        <div className="space-y-3">
          <p className="text-xs text-slate-400">{results.length} results found</p>
          {results.map((r, i) => (
            <div
              key={i}
              className="bg-slate-900 border border-slate-800 hover:border-slate-700 rounded-xl p-5 space-y-3 transition-all group"
            >
              <div className="flex items-start justify-between gap-4">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-mono text-sm font-bold text-cyan-400">{r.cve_id}</span>
                  <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${severityColor(r.cvss_score)}`}>
                    {severityLabel(r.cvss_score)} {r.cvss_score.toFixed(1)}
                  </span>
                  {r.cwe_ids?.map((cwe) => (
                    <span key={cwe} className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-violet-500/10 text-violet-400 border border-violet-500/20">
                      {cwe}
                    </span>
                  ))}
                </div>
                <div className="flex items-center gap-2 flex-shrink-0">
                  <span className="text-[10px] text-emerald-400 font-mono bg-emerald-500/10 px-2 py-0.5 rounded-full border border-emerald-500/20">
                    {(r.similarity_score * 100).toFixed(1)}% match
                  </span>
                  <a
                    href={`https://nvd.nist.gov/vuln/detail/${r.cve_id}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-slate-500 hover:text-cyan-400 transition-colors opacity-0 group-hover:opacity-100"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                </div>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed line-clamp-3">{r.description}</p>

              <p className="text-[10px] text-slate-600 font-mono truncate">{r.source_file}</p>
            </div>
          ))}
        </div>
      )}

      {!searched && !searching && (
        <div className="text-center py-16 text-slate-600">
          <Database className="w-10 h-10 mx-auto mb-3 opacity-20" />
          <p className="text-sm">Enter a search query to explore the CVE knowledge base.</p>
          <p className="text-xs mt-1">Supports natural language, CVE IDs, and keyword filters.</p>
        </div>
      )}
    </div>
  );
};
