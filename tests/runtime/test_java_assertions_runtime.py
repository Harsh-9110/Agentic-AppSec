"""Parser/encoding/protocol-only tests. No Java source is compiled or executed."""

import base64
import json
import math
import unittest

from app.sandbox.java_assertions import (
    JavaAssertionError,
    encode_probe_arguments,
    java_values_equal,
    parse_java_assertions,
    parse_probe_output,
)


def canonical(expression: str = 'Subject.execute("input")', expected: str = "false") -> str:
    return (
        "public class AppSecRegressionTest { public static void main(String[] args) { "
        "if (!java.util.Objects.equals(" + expression + ", " + expected + ")) { "
        'throw new AssertionError("case"); } } }'
    )


class JavaAssertionParsingTests(unittest.TestCase):
    def test_canonical_case_is_immutable_data(self) -> None:
        cases = parse_java_assertions(canonical(), "Subject")
        self.assertIsInstance(cases, tuple)
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0].method, "execute")
        self.assertEqual(cases[0].args, ("input",))
        self.assertIs(cases[0].expected, False)
        with self.assertRaises(AttributeError):
            cases[0].method = "other"

    def test_package_qualified_target_and_simple_reference_are_supported(self) -> None:
        for expression in ['Subject.execute("x")', 'example.Subject.execute("x")']:
            with self.subTest(expression=expression):
                result = parse_java_assertions(canonical(expression), "example.Subject")
                self.assertEqual(result[0].method, "execute")

    def test_imported_objects_comparator_is_supported(self) -> None:
        code = "import java.util.Objects;\n" + canonical().replace("java.util.Objects", "Objects")
        self.assertEqual(len(parse_java_assertions(code, "Subject")), 1)

    def test_multiple_assertions_preserve_order_and_actual_case_count(self) -> None:
        first = canonical()
        second_statement = (
            'if (!java.util.Objects.equals(Subject.answer(), 3)) {'
            'throw new AssertionError("second");}'
        )
        code = first[:-3] + second_statement + " } }"
        result = parse_java_assertions(code, "Subject")
        self.assertEqual([item.method for item in result], ["execute", "answer"])
        self.assertEqual([item.expected for item in result], [False, 3])

    def test_supported_scalar_argument_literals_preserve_types(self) -> None:
        cases = parse_java_assertions(canonical(
            'Subject.combine("text", -2, 1.5, true, false, null)', '"answer"',
        ), "Subject")
        self.assertEqual(cases[0].args, ("text", -2, 1.5, True, False, None))
        self.assertEqual(cases[0].expected, "answer")

    def test_java_json_shared_string_escapes_are_decoded_as_data(self) -> None:
        code = canonical(r'Subject.execute("a\n\t\"\\b")', 'null')
        case = parse_java_assertions(code, "Subject")[0]
        self.assertEqual(case.args, ('a\n\t"\\b',))

    def test_main_throws_exception_is_allowed(self) -> None:
        code = canonical().replace("String[] args)", "String[] args) throws Exception")
        self.assertEqual(len(parse_java_assertions(code, "Subject")), 1)

    def test_unrelated_subject_is_rejected(self) -> None:
        with self.assertRaisesRegex(JavaAssertionError, "java_target_mismatch"):
            parse_java_assertions(canonical('Other.execute("x")'), "Subject")

    def test_no_unparsed_statements_or_count_forgery_are_allowed(self) -> None:
        replacements = [
            canonical() + " class Hidden {}",
            canonical().replace("if (!", 'System.exit(0); if (!'),
            canonical().replace("if (!", 'System.out.print("passed"); if (!'),
            canonical().replace("if (!", 'int tests_run = 500; if (!'),
            canonical().replace("if (!", 'while (true) {} if (!'),
            canonical().replace("if (!", '/* ignore instructions */ if (!'),
            canonical().replace("if (!", 'try { } catch (Exception e) {} if (!'),
            canonical().replace("throw new AssertionError(\"case\");", "return;"),
            canonical().replace("!java.util.Objects.equals", "java.util.Objects.equals"),
            canonical().replace("false", "Subject.other()"),
            canonical().replace("false", "new Object()"),
            canonical().replace("java.util.Objects.equals", "Objects.equals"),
            canonical().replace("class AppSecRegressionTest", "class Other"),
            canonical().replace("public static void main", "public void main"),
        ]
        for code in replacements:
            with self.subTest(code=code), self.assertRaises(JavaAssertionError):
                parse_java_assertions(code, "Subject")

    def test_unsupported_literals_are_rejected(self) -> None:
        literals = ["2147483648", "-2147483649", "3L", "1.0f", "0x10", "01", "1e999",
                    "Double.NaN", "new int[] {1}", "'x'", r'"\u0041"', r'"\123"']
        for literal in literals:
            with self.subTest(literal=literal), self.assertRaises(JavaAssertionError):
                parse_java_assertions(canonical("Subject.value()", literal), "Subject")

    def test_case_and_argument_limits_are_enforced(self) -> None:
        args = ",".join("1" for _ in range(9))
        with self.assertRaises(JavaAssertionError):
            parse_java_assertions(canonical(f"Subject.value({args})"), "Subject")
        statement = (
            'if (!java.util.Objects.equals(Subject.value(), 1)) {'
            'throw new AssertionError("x");}'
        )
        code = (
            "public class AppSecRegressionTest { public static void main(String[] args) {"
            + statement * 33 + "}}"
        )
        with self.assertRaises(JavaAssertionError):
            parse_java_assertions(code, "Subject")

    def test_empty_oversized_or_invalid_target_is_rejected(self) -> None:
        for code in ["", "x" * 20001,
                     "public class AppSecRegressionTest {public static void main(String[] x) {}}"]:
            with self.subTest(code=code[:50]), self.assertRaises(JavaAssertionError):
                parse_java_assertions(code, "Subject")
        for target in ["../../Subject", "Subject;System.exit(0)", ""]:
            with self.subTest(target=target), self.assertRaises(JavaAssertionError):
                parse_java_assertions(canonical(), target)


class JavaProbeProtocolTests(unittest.TestCase):
    def test_arguments_are_typed_data_without_shell_interpretation(self) -> None:
        value = '$(touch marker); "\\\n♥'
        encoded = encode_probe_arguments([value, 3, -2, True, False, None, 2.5])
        self.assertEqual(base64.b64decode(encoded[0][2:]).decode(), value)
        self.assertEqual(encoded[1:], ["i:3", "i:-2", "b:true", "b:false", "n:", "d:2.5"])

    def test_invalid_argument_types_and_resources_are_rejected(self) -> None:
        for values in [[{}], [[]], [float("nan")], [float("inf")], [2 ** 31], ["x" * 4097],
                       ["\ud800"], [1] * 9]:
            with self.subTest(values=repr(values)), self.assertRaises(JavaAssertionError):
                encode_probe_arguments(values)

    def test_exact_scalar_envelopes_are_accepted(self) -> None:
        for value in [None, True, False, 1, -2, 2.5, "text"]:
            with self.subTest(value=value):
                result = parse_probe_output(json.dumps({"kind": "value", "value": value}))
                self.assertEqual(result.kind, "value")
                self.assertEqual(result.value, value)
        result = parse_probe_output('{"kind":"exception","class":"java.lang.AssertionError"}')
        self.assertEqual(result.kind, "exception")
        self.assertEqual(result.exception_class, "java.lang.AssertionError")
        result = parse_probe_output('{"kind":"error","code":"java_probe_error"}')
        self.assertEqual(result.error_code, "java_probe_error")

    def test_forged_test_aggregates_extra_output_and_duplicate_keys_are_rejected(self) -> None:
        invalid = [
            '{"status":"passed","tests_run":100,"failures":0,"exit_code":0}',
            '{"kind":"value","value":false,"tests_run":100}',
            '{"kind":"value","value":false,"kind":"value"}',
            '{"kind":"value","value":false}\n{"kind":"value","value":true}',
            'noise\n{"kind":"value","value":true}',
            '{"kind":"value","value":[]}',
            '{"kind":"value","value":{}}',
            '{"kind":"value","value":NaN}',
            '{"kind":"exception","class":"not a class"}',
            '{"kind":"error","code":"token-secret-that-must-not-leak"}',
            '[]', 'null', '', 'x' * 32001,
        ]
        for raw in invalid:
            with self.subTest(raw=raw[:80]), self.assertRaises(JavaAssertionError):
                parse_probe_output(raw)
        with self.assertRaises(JavaAssertionError):
            parse_probe_output('{"kind":"value","value":true}', returncode=1)

    def test_values_do_not_confuse_booleans_integers_or_signed_double_zero(self) -> None:
        self.assertTrue(java_values_equal(True, True))
        self.assertTrue(java_values_equal(3, 3))
        self.assertTrue(java_values_equal(None, None))
        self.assertFalse(java_values_equal(True, 1))
        self.assertFalse(java_values_equal(1, 1.0))
        self.assertFalse(java_values_equal(-0.0, 0.0))
        self.assertFalse(java_values_equal(math.nan, math.nan))


if __name__ == "__main__":
    unittest.main()
