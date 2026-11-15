import java.io.IOException;

public final class CommandService {
    /** Launch command text supplied by an external request. */
    public static Process launch(String command) throws IOException {
        return Runtime.getRuntime().exec(command);
    }
}
