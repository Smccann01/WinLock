// esbuild only defines this flag for the Store bundle.
declare const WINLOCK_STORE: boolean;
export const storeEdition = typeof WINLOCK_STORE !== "undefined" && WINLOCK_STORE;
export const controller = storeEdition ? "WinLockStoreCtl.exe" : ".\\control.exe";
