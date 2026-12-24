import unittest

from psinvestigator.encoded import decode_command
from tests.fixtures.synthetic import encode

TEXT = "Write-Output 'test \u00e4'"


class EncodedCommandTests(unittest.TestCase):
    def test_every_accepted_spelling(self):
        name = "encodedcommand"
        spellings = [f"-{name[:n]}" for n in range(1, len(name) + 1)]
        spellings += ["-ec", "-EnC", "/enc", "\u2013enc", "\u2014enc", "\u2015enc"]
        for spelling in spellings:
            with self.subTest(spelling=spelling):
                decoded = decode_command(f'"C:\\x y\\powershell.exe" -NoProfile {spelling} "{encode(TEXT)}"')
                self.assertEqual((decoded.status, decoded.text), ("decoded", TEXT))

    def test_similar_parameters_are_not_encoded_commands(self):
        for argument in ("-ExecutionPolicy Bypass", "-ep Bypass", "-ea AAAA", "-EncodedArguments AAAA", "-NoProfile"):
            with self.subTest(argument=argument):
                self.assertEqual(decode_command(f"powershell.exe {argument}").status, "absent")

    def test_parameter_inside_command_text_is_ignored(self):
        self.assertEqual(decode_command(f"pwsh -Command echo -enc {encode(TEXT)}").status, "absent")

    def test_other_program_is_ignored(self):
        self.assertEqual(decode_command(f"tool.exe -enc {encode(TEXT)}").status, "absent")

    def test_no_command_line(self):
        for value in (None, "", "powershell.exe"):
            self.assertEqual(decode_command(value).status, "absent")

    def test_missing_value(self):
        self.assertEqual(decode_command("powershell.exe -enc").status, "missing_value")

    def test_invalid_base64(self):
        for value in ("!!!", "QUJD*", "QQ", "\u00e4\u00e4\u00e4\u00e4"):
            with self.subTest(value=value):
                self.assertEqual(decode_command(f"powershell.exe -enc {value}").status, "invalid_base64")

    def test_invalid_utf16le(self):
        for value in ("QQ==", "ANg="):  # one byte; a lone surrogate
            with self.subTest(value=value):
                self.assertEqual(decode_command(f"powershell.exe -enc {value}").status, "invalid_utf16le")
