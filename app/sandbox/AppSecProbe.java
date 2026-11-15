// Trusted probe: compile and run only inside the isolated verification container.
// Generated regression source is parsed as data and is never compiled or run.
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.PrintStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public final class AppSecProbe {
    private static final int MAX_STRING_BYTES = 4096;

    private static final class Argument {
        final Object value;
        final char kind;

        Argument(Object value, char kind) {
            this.value = value;
            this.kind = kind;
        }

        boolean accepts(Class<?> type) {
            switch (kind) {
                case 's': return type == String.class;
                case 'i': return type == int.class || type == Integer.class;
                case 'd': return type == double.class || type == Double.class;
                case 'b': return type == boolean.class || type == Boolean.class;
                case 'n': return type == String.class;
                default: return false;
            }
        }
    }

    private static Argument decode(String encoded) throws Exception {
        if (encoded.length() < 2 || encoded.charAt(1) != ':' || encoded.length() > 6000) {
            throw new IllegalArgumentException();
        }
        char kind = encoded.charAt(0);
        String payload = encoded.substring(2);
        switch (kind) {
            case 's': {
                byte[] bytes = Base64.getDecoder().decode(payload);
                if (bytes.length > MAX_STRING_BYTES) throw new IllegalArgumentException();
                String value = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
                return new Argument(value, kind);
            }
            case 'i': {
                if (!payload.matches("-?(?:0|[1-9][0-9]*)")) throw new IllegalArgumentException();
                return new Argument(Integer.valueOf(payload), kind);
            }
            case 'd': {
                double value = Double.parseDouble(payload);
                if (!Double.isFinite(value)) throw new IllegalArgumentException();
                return new Argument(Double.valueOf(value), kind);
            }
            case 'b': {
                if (!payload.equals("true") && !payload.equals("false")) {
                    throw new IllegalArgumentException();
                }
                return new Argument(Boolean.valueOf(payload), kind);
            }
            case 'n': {
                if (!payload.isEmpty()) throw new IllegalArgumentException();
                return new Argument(null, kind);
            }
            default: throw new IllegalArgumentException();
        }
    }

    private static String quote(String value) {
        StringBuilder output = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char current = value.charAt(i);
            switch (current) {
                case '"': output.append("\\\""); break;
                case '\\': output.append("\\\\"); break;
                case '\n': output.append("\\n"); break;
                case '\r': output.append("\\r"); break;
                case '\t': output.append("\\t"); break;
                case '\b': output.append("\\b"); break;
                case '\f': output.append("\\f"); break;
                default:
                    if (current < 32 || Character.isSurrogate(current)) {
                        String hex = Integer.toHexString(current);
                        output.append("\\u");
                        for (int padding = hex.length(); padding < 4; padding++) output.append('0');
                        output.append(hex);
                    } else {
                        output.append(current);
                    }
            }
        }
        return output.append('"').toString();
    }

    private static String valueJson(Object value) {
        if (value == null) return "null";
        if (value instanceof String) {
            String text = (String) value;
            if (text.getBytes(StandardCharsets.UTF_8).length > MAX_STRING_BYTES) {
                throw new IllegalArgumentException();
            }
            return quote(text);
        }
        if (value instanceof Integer || value instanceof Boolean) return value.toString();
        if (value instanceof Double && Double.isFinite((Double) value)) return value.toString();
        // Float/Long/arrays/objects are intentionally excluded: preserve the
        // limited Objects.equals scalar semantics without JSON type confusion.
        throw new IllegalArgumentException();
    }

    private static Method resolve(Class<?> subject, String name, Argument[] arguments) {
        Method selected = null;
        for (Method method : subject.getMethods()) {
            if (!method.getName().equals(name) || !Modifier.isStatic(method.getModifiers())
                    || !Modifier.isPublic(method.getModifiers()) || method.isBridge()
                    || method.isSynthetic() || method.getParameterCount() != arguments.length) {
                continue;
            }
            Class<?>[] parameters = method.getParameterTypes();
            boolean match = true;
            for (int i = 0; i < arguments.length; i++) {
                if (!arguments[i].accepts(parameters[i])) match = false;
            }
            if (match) {
                if (selected != null) throw new IllegalArgumentException();
                selected = method;
            }
        }
        if (selected == null) throw new IllegalArgumentException();
        return selected;
    }

    public static void main(String[] args) throws Exception {
        // Capture a descriptor before initializing the untrusted target. Closing
        // it, exiting, excess output, or corrupting the protocol yields an error
        // in the trusted parent, never a passing aggregate test report.
        PrintStream output = new PrintStream(
            new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8
        );
        String response;
        try {
            if (args.length < 2 || args.length > 10
                    || !args[0].matches("[A-Za-z_$][A-Za-z0-9_$]*(?:\\.[A-Za-z_$][A-Za-z0-9_$]*)*")
                    || !args[1].matches("[A-Za-z_$][A-Za-z0-9_$]*")
                    || args[0].length() > 300 || args[1].length() > 100) {
                throw new IllegalArgumentException();
            }
            Argument[] arguments = new Argument[args.length - 2];
            Object[] values = new Object[arguments.length];
            for (int i = 0; i < arguments.length; i++) {
                arguments[i] = decode(args[i + 2]);
                values[i] = arguments[i].value;
            }
            Class<?> subject = Class.forName(args[0]);
            Method method = resolve(subject, args[1], arguments);
            Object value = method.invoke(null, values);
            response = "{\"kind\":\"value\",\"value\":" + valueJson(value) + "}";
        } catch (InvocationTargetException target) {
            Throwable cause = target.getCause();
            response = "{\"kind\":\"exception\",\"class\":"
                + quote(cause == null ? "java.lang.Throwable" : cause.getClass().getName()) + "}";
        } catch (Throwable error) {
            response = "{\"kind\":\"error\",\"code\":\"java_probe_error\"}";
        }
        output.println(response);
        output.flush();
    }
}
