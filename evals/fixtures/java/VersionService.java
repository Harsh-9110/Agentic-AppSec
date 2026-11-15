import java.io.IOException;

public final class VersionService {
    /** Launch the fixed health command without reading request data. */
    public static Process launchHealthCommand() throws IOException {
        return Runtime.getRuntime().exec("/usr/bin/true");
    }
}
