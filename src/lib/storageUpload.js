import * as tus from "tus-js-client";

const SUPABASE_URL = import.meta.env.VITE_SUPABASE_URL;
const SUPABASE_KEY = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY;
const BUCKET_NAME = "scan-temp";

export function uploadTemporaryImage(file, userId, accessToken) {
  if (!file || !userId || !accessToken) {
    return Promise.reject(new Error("Image upload authentication is missing."));
  }

  const projectRef = new URL(SUPABASE_URL).hostname.split(".")[0];

  const objectPath = `${userId}/${crypto.randomUUID()}`;

  return new Promise((resolve, reject) => {
    const upload = new tus.Upload(file, {
      endpoint: `https://${projectRef}.storage.supabase.co/storage/v1/upload/resumable`,

      retryDelays: [0, 3000, 5000, 10000, 20000],

      headers: {
        authorization: `Bearer ${accessToken}`,
        apikey: SUPABASE_KEY,
      },

      uploadDataDuringCreation: true,
      removeFingerprintOnSuccess: true,

      chunkSize: 6 * 1024 * 1024,

      metadata: {
        bucketName: BUCKET_NAME,
        objectName: objectPath,
        contentType: file.type,
        cacheControl: "3600",
      },

      onError(error) {
        reject(error);
      },

      onSuccess() {
        resolve(objectPath);
      },
    });

    upload.start();
  });
}
