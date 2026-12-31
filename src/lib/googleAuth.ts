import { getApp, getApps, initializeApp } from 'firebase/app';
import {
  GoogleAuthProvider,
  getAuth,
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  type Auth,
  type User,
} from 'firebase/auth';
import firebaseConfig from '../../firebase-applet-config.json';

export const SCOPES = [
  'https://www.googleapis.com/auth/userinfo.email',
  'https://www.googleapis.com/auth/userinfo.profile',
];

let cachedAuth: Auth | null = null;
let cachedProvider: GoogleAuthProvider | null = null;
// Keep Google OAuth access token strictly in JS memory (never localStorage/sessionStorage).
let cachedAccessToken: string | null = null;
let isPopupInProgress = false;

function ensureFirebaseAuth(): { auth: Auth; provider: GoogleAuthProvider } | null {
  if (cachedAuth && cachedProvider) {
    return { auth: cachedAuth, provider: cachedProvider };
  }
  try {
    if (!firebaseConfig?.apiKey || !firebaseConfig?.authDomain || !firebaseConfig?.projectId) {
      return null;
    }
    const app = getApps().length > 0 ? getApp() : initializeApp(firebaseConfig);
    const auth = getAuth(app);
    const provider = new GoogleAuthProvider();
    for (const scope of SCOPES) {
      provider.addScope(scope);
    }
    provider.setCustomParameters({ prompt: 'select_account' });
    cachedAuth = auth;
    cachedProvider = provider;
    return { auth, provider };
  } catch (err) {
    console.error('Firebase Auth initialization failed:', err instanceof Error ? err.message : 'Unknown error');
    return null;
  }
}

export function getGoogleAccessToken(): string | null {
  return cachedAccessToken;
}

export function initGoogleAuthListener(
  onSessionFound: (idToken: string, user: User) => void,
  onNoSession: () => void,
): () => void {
  const ctx = ensureFirebaseAuth();
  if (!ctx) {
    onNoSession();
    return () => {};
  }
  try {
    return onAuthStateChanged(
      ctx.auth,
      async (user) => {
        if (isPopupInProgress) {
          return;
        }
        if (!user) {
          cachedAccessToken = null;
          onNoSession();
          return;
        }
        const isGoogleUser = user.providerData.some((p) => p.providerId === 'google.com');
        if (!isGoogleUser) {
          cachedAccessToken = null;
          onNoSession();
          return;
        }
        try {
          const idToken = await user.getIdToken();
          onSessionFound(idToken, user);
        } catch {
          cachedAccessToken = null;
          onNoSession();
        }
      },
      () => {
        cachedAccessToken = null;
        onNoSession();
      },
    );
  } catch {
    onNoSession();
    return () => {};
  }
}

export async function signInWithGoogle(): Promise<{
  user: User;
  idToken: string;
  accessToken: string | null;
}> {
  const ctx = ensureFirebaseAuth();
  if (!ctx) {
    throw new Error('Google sign-in is unavailable on this host.');
  }
  isPopupInProgress = true;
  try {
    const result = await signInWithPopup(ctx.auth, ctx.provider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    cachedAccessToken = credential?.accessToken ?? null;
    const idToken = await result.user.getIdToken(true);
    return {
      user: result.user,
      idToken,
      accessToken: cachedAccessToken,
    };
  } finally {
    isPopupInProgress = false;
  }
}

export async function googleSignOut(): Promise<void> {
  cachedAccessToken = null;
  const ctx = ensureFirebaseAuth();
  if (!ctx) return;
  try {
    await signOut(ctx.auth);
  } catch {
    // Cleanly ignore if no Firebase session exists
  }
}
