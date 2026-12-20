import axios from 'axios';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000/api/v1';

export const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 60000,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Attach token to every request automatically
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('adapt_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// On 401, clear token gracefully without forcing infinite window reloads
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('adapt_token');
    }
    return Promise.reject(error);
  }
);

export interface Project {
  id: string;
  name: string;
  description?: string;
  target_environment: string;
  tags: string[];
  created_at: string;
}

export interface Finding {
  id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cvss_score: number;
  description: string;
  affected_endpoint?: string;
  owasp_category?: string;
  cwe_id?: string;
  remediation: string;
  confidence_score: number;
  reasoning_trace: any[];
  created_at: string;
}

export interface KnowledgeResult {
  cve_id: string;
  description: string;
  cvss_score: number;
  cwe_ids: string[];
  similarity_score: number;
  source_file: string;
}

export interface CrawlStartConfig {
  project_id: string;
  target_url: string;
  max_depth?: number;
  max_pages?: number;
  use_js_rendering?: boolean;
  device_emulation?: string;
  proxy_url?: string;
  honor_robots_txt?: boolean;
  rate_limit_delay?: number;
  auth_bearer_token?: string;
}

export interface CrawledPage {
  id: string;
  job_id: string;
  url: string;
  path: string;
  status_code: number;
  page_title?: string;
  content_type?: string;
  is_duplicate: boolean;
  page_category?: string;
  extracted_links: string[];
  network_requests: any[];
  load_time_ms: number;
  created_at: string;
}

export interface CrawlJob {
  id: string;
  project_id: string;
  target_url: string;
  status: 'running' | 'completed' | 'failed';
  config: Record<string, any>;
  pages_crawled: number;
  endpoints_found: number;
  findings_count: number;
  error_message?: string;
  created_at: string;
  completed_at?: string;
  pages?: CrawledPage[];
}

