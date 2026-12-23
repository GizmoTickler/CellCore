/** The browser's own QR reader. Chrome has it on Android, ChromeOS and macOS; others do not. */
interface QrDetector {
  detect(image: ImageBitmapSource): Promise<Array<{ rawValue: string }>>;
}
type QrDetectorClass = new (options: { formats: string[] }) => QrDetector;

const detectorClass = () => (globalThis as { BarcodeDetector?: QrDetectorClass }).BarcodeDetector;

export const canReadQrImage = () => typeof detectorClass() === "function";

/** The text of the first QR code in a picture. The picture stays in the browser. */
export async function readQrImage(file: Blob): Promise<string> {
  const Detector = detectorClass();
  if (!Detector) throw new Error("This browser cannot read QR codes. Paste the code instead.");
  const image = await createImageBitmap(file);
  try {
    const [found] = await new Detector({ formats: ["qr_code"] }).detect(image);
    if (!found) throw new Error("No QR code found in this picture.");
    return found.rawValue.trim();
  } finally {
    image.close();
  }
}
