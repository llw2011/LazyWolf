package local.lazywolf.client.scan;

/** Plain JVM check against the Kotlin class used in the APK. */
public final class PreviewTransformCheck {
    public static void main(String[] args) {
        int cases = 0;
        for (int sensor = 0; sensor < 360; sensor += 90) {
            for (int display = 0; display < 360; display += 90) {
                for (int[] view : new int[][]{{800, 800}, {900, 600}, {600, 900}}) {
                    int w = view[0], h = view[1];
                    PreviewTransform t = new PreviewTransform(1280, 720, sensor, display, w, h);
                    if (t.getRotation() != -display) throw new AssertionError("Double rotation");
                    float x = t.getScaleX() * w, y = t.getScaleY() * h;
                    float aspect = sensor % 180 == 0 ? 1280f / 720 : 720f / 1280;
                    if (Math.abs(x / y - aspect) > .001f) throw new AssertionError("Stretched preview");
                    float dx = (display % 180 == 0 ? x : y) - w;
                    float dy = (display % 180 == 0 ? y : x) - h;
                    if (Math.abs(Math.min(dx, dy)) > .001f) throw new AssertionError("Wrong crop");
                    cases++;
                }
            }
        }
        System.out.println("QR preview transforms passed: " + cases);
    }
}
