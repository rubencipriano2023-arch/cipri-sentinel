const API = import.meta.env.VITE_API_URL || '/api/v1';
export type Vulnerability = { id:number; cve_id:string; title:string; asset_name:string; asset_criticality:number; cvss_score:number|null; epss_score:number|null; in_kev:boolean; status:string; risk_score:number; risk_level:string; rationale:string };
export type Summary = { total:number; open:number; kev:number; by_risk:Record<string,number>; latest:Vulnerability[] };
export type AuditEvent = { id:number; username:string; action:string; detail:string; created_at:string };
let token = localStorage.getItem('sentinel_token') || '';
export function setToken(value:string) { token=value; if(value) localStorage.setItem('sentinel_token',value); else localStorage.removeItem('sentinel_token'); }
async function request<T>(path:string, init:RequestInit={}):Promise<T> {
  const headers = new Headers(init.headers); if(token) headers.set('Authorization',`Bearer ${token}`);
  if(init.body && !(init.body instanceof FormData)) headers.set('Content-Type','application/json');
  const response = await fetch(`${API}${path}`,{...init,headers});
  if(!response.ok) {
    const data=await response.json().catch(()=>({detail:response.statusText}));
    if(response.status === 401) {
      setToken('');
      window.dispatchEvent(new Event('sentinel-auth-expired'));
    }
    throw new Error(data.detail || 'Request failed');
  }
  return response.json() as Promise<T>;
}
export async function login(username:string,password:string) { const body=new URLSearchParams({username,password}); const response=await fetch(`${API}/auth/token`,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body}); if(!response.ok) throw new Error('Invalid username or password'); const data=await response.json(); setToken(data.access_token); }
export const getSummary=()=>request<Summary>('/dashboard/summary');
export const getVulnerabilities=()=>request<Vulnerability[]>('/vulnerabilities?limit=200');
export const getAudit=()=>request<AuditEvent[]>('/audit?limit=100');
export const createVulnerability=(data:object)=>request<Vulnerability>('/vulnerabilities',{method:'POST',body:JSON.stringify(data)});
export const updateStatus=(id:number,status:string)=>request<Vulnerability>(`/vulnerabilities/${id}`,{method:'PATCH',body:JSON.stringify({status})});
export const enrichVulnerability=(id:number)=>request<{vulnerability:Vulnerability;intelligence:{sources:string[];warnings:string[]}}>(`/vulnerabilities/${id}/enrich`,{method:'POST'});
export async function importCsv(file:File) { const form=new FormData(); form.append('file',file); return request<{created:number;skipped:number}>('/vulnerabilities/import-csv',{method:'POST',body:form}); }
