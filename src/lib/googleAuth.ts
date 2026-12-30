import { getApp, getApps, initializeApp } from 'firebase/app';
import {
  GoogleAuthProvider,
  getAuth,
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import firebaseConfig from '../../firebase-applet-config.json';

export const SCOPES = [
  'https://www.googleapis.com/auth/userinfo.email',
  'https://www.googleapis.com/auth/userinfo.profile',
];

const app = getApps().length > 0 ? getApp() : initializeApp(firebaseConfig);
const auth = getAuth(app);

const provider = new GoogleAuthProvider();
for (const scope of SCOPES) {
  provider.addScope(scope);
}
provider.setCustomParameters({ prompt: 'select_account' });

// Keep Google OAuth access token strictly in JS memory (never localStorage/sessionStorage).
let cachedAccessToken: string | null = null;
let isPopupInProgress = false;

export function getGoogleAccessToken(): string | null {
  return cachedAccessToken;
}

export function initGoogleAuthListener(
  onSessionFound: (idToken: string, user: User) => void,
  onNoSession: () => void,
): () => void {
  return onAuthStateChanged(auth, async (user) => {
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
  });
}

export async function signInWithGoogle(): Promise<{
  user: User;
  idToken: string;
  accessToken: string | null;
}> {
  isPopupInProgress = true;
  try {
    const result = await signInWithPopup(auth, provider);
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
  try {
    await signOut(auth);
  } catch {
    // Cleanly ignore if no Firebase session exists
  }
}
