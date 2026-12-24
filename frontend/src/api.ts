import axios from 'axios';

const baseURL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:4000';
export const api = axios.create({baseURL, withCredentials:true, headers:{'Content-Type':'application/json'}});
let accessToken: string | null = null;
export const setAccessToken = (token:string|null) => { accessToken = token; };

export async function encryptPayload(data: unknown) {
  const response = await api.get('/api/crypto/public-key');
  const pem = String(response.data.publicKey).replace(/-----[^-]+-----/g,'').replace(/\s/g,'');
  const binary = atob(pem);
  const der = Uint8Array.from(binary, c=>c.charCodeAt(0));
  const publicKey = await crypto.subtle.importKey('spki', der, {name:'RSA-OAEP',hash:'SHA-256'}, false, ['encrypt']);
  const aesKey = await crypto.subtle.generateKey({name:'AES-GCM',length:256}, true, ['encrypt']);
  const rawKey = await crypto.subtle.exportKey('raw', aesKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(data));
  const ciphertext = await crypto.subtle.encrypt({name:'AES-GCM',iv}, aesKey, plaintext);
  const encryptedKey = await crypto.subtle.encrypt({name:'RSA-OAEP'}, publicKey, rawKey);
  const all = new Uint8Array(ciphertext);
  const tag = all.slice(all.length-16);
  const body = all.slice(0,all.length-16);
  const b64 = (bytes:ArrayBuffer|Uint8Array) => {
    const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let s=''; u.forEach(b=>s+=String.fromCharCode(b)); return btoa(s);
  };
  return {encryptedKey:b64(encryptedKey),iv:b64(iv),authTag:b64(tag),ciphertext:b64(body)};
}

api.interceptors.request.use(config=>{
  if(accessToken) config.headers.Authorization = `Bearer ${accessToken}`;
  return config;
});
let refreshing: Promise<string|null>|null = null;
api.interceptors.response.use(r=>r, async error=>{
  const original = error.config;
  if(error.response?.status===401 && original && !original._retry &&
     !String(original.url).includes('/auth/login') && !String(original.url).includes('/auth/refresh')) {
    original._retry = true;
    refreshing ??= api.post('/api/auth/refresh').then(r=>{
      setAccessToken(r.data.accessToken); return r.data.accessToken as string;
    }).catch(()=>{setAccessToken(null); return null;}).finally(()=>{refreshing=null;});
    const token = await refreshing;
    if(token){original.headers.Authorization=`Bearer ${token}`; return api(original);}
  }
  return Promise.reject(error);
});

export async function postAuth(path:string, data:unknown) {
  const body = import.meta.env.VITE_USE_PAYLOAD_ENCRYPTION === 'true' ? await encryptPayload(data) : data;
  return api.post(path, body);
}
