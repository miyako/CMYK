import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("initialize", ROOT / "scripts" / "initialize.py")
initializer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(initializer)


class InitializerTests(unittest.TestCase):
    def setUp(self):
        if json.loads((ROOT / "template.json").read_text())["initialized"]:
            self.skipTest("fresh-template initializer tests require retained cli-starters/")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in ("component", "cli-starters", "tests/host"):
            shutil.copytree(ROOT / name, self.root / name)
        for name in ("template.json", "package.json", "README.md"):
            shutil.copy2(ROOT / name, self.root / name)

    def configure(self, language="go", **changes):
        args = dict(repository="hello-tools", namespace="AcmeHello", cli="hello-cli",
                    language=language, feature="A deterministic greeting")
        args.update(changes)
        return initializer.initialize(self.root, **args)

    def test_each_language_names_namespace_docs_and_resources(self):
        for language in ("go", "rust", "cpp"):
            with self.subTest(language=language):
                # Each language starts with an untouched template.
                temporary = tempfile.TemporaryDirectory()
                self.addCleanup(temporary.cleanup)
                destination = Path(temporary.name) / "checkout"
                shutil.copytree(self.root, destination)
                initializer.initialize(destination, "hello-tools", "AcmeHello", "hello-cli", language, "Greeting")
                config = json.loads((destination / "template.json").read_text())
                self.assertEqual(config["language"], language)
                self.assertTrue(config["initialized"])
                component = destination / "component" / "hello-tools"
                self.assertTrue((component / "Project" / "hello-tools.4DProject").is_file())
                self.assertFalse((destination / "component" / "4d-component-template").exists())
                self.assertFalse((destination / "cli-starters").exists())
                manifests = {"go": "go.mod", "rust": "Cargo.toml", "cpp": "CMakeLists.txt"}
                self.assertTrue((destination / "cli" / manifests[language]).is_file())
                settings = ET.parse(component / "Project" / "Sources" / "settings.4DSettings")
                self.assertEqual(settings.find(".//general").attrib["component_classStore_name"], "AcmeHello")
                catalog = ET.parse(component / "Project" / "Sources" / "catalog.4DCatalog").getroot()
                self.assertEqual(catalog.attrib["name"], "hello-tools")
                self.assertEqual(catalog.attrib["uuid"], uuid.uuid5(uuid.NAMESPACE_URL, "hello-tools/AcmeHello").hex.upper())
                self.assertEqual(json.loads((destination / "package.json").read_text())["name"], "hello-tools")
                self.assertEqual(json.loads((destination / "tests/host/Project/Sources/dependencies.json").read_text())["dependencies"], {"hello-tools": {}})
                for directory in (component, destination / "cli", destination / "tests/host"):
                    for path in directory.rglob("*"):
                        if path.is_file() and path.suffix != ".png":
                            text = path.read_text(encoding="utf-8")
                            self.assertNotIn("TemplateCLI", text, path)
                            self.assertNotIn("4d-component-template", text, path)
                            self.assertNotIn("component-cli", text, path)
                self.assertIn("cs.AcmeHello.Greeting", (destination / "README.md").read_text())
                self.assertTrue((component / "Resources" / "logo.png").is_file())
                notices = {"go": "Go-LICENSE.txt", "rust": "Rust-LICENSE-MIT.txt"}
                if language in notices:
                    self.assertEqual((component / "Resources/licenses" / notices[language]).read_bytes(),
                                     (destination / "cli/licenses" / notices[language]).read_bytes())

    def test_idempotence_and_reconfiguration_rejection(self):
        self.assertTrue(self.configure())
        files = {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        self.assertFalse(self.configure())
        self.assertEqual(files, {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob("*") if p.is_file()})
        with self.assertRaisesRegex(ValueError, "already initialized"):
            self.configure(namespace="AnotherNamespace")

    def test_invalid_inputs_do_not_mutate(self):
        cases = [
            {"repository": "../escape"}, {"repository": "owner/name"}, {"repository": "name.with.dot"},
            {"repository": "4d-component-template"}, {"repository": ""}, {"repository": "a" * 81},
            {"repository": "CON"}, {"repository": "Lpt9"},
            {"namespace": "cs"}, {"namespace": "TemplateCLI"}, {"namespace": "123abc"},
            {"namespace": "Name.Space"}, {"namespace": "name-with-dash"}, {"namespace": "a" * 32},
            {"cli": "../../bad"}, {"cli": "BadName"}, {"cli": "x; echo"}, {"cli": "a" * 64},
            {"cli": "nul"}, {"cli": "com1"},
            {"language": "python"}, {"feature": ""}, {"feature": "bad\nline"}, {"feature": "x" * 201},
        ]
        original = {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        for changes in cases:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.configure(**changes)
            self.assertEqual(original, {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob("*") if p.is_file()})

    def test_missing_project_does_not_partially_initialize(self):
        (self.root / "component/4d-component-template/Project/4d-component-template.4DProject").unlink()
        with self.assertRaisesRegex(ValueError, ".4DProject"):
            self.configure()
        self.assertFalse((self.root / "cli").exists())
        self.assertFalse(json.loads((self.root / "template.json").read_text())["initialized"])

    def test_case_and_substitution_collision(self):
        self.configure(repository="TemplateCLI", namespace="OtherSpace", cli="component-cli")
        settings = ET.parse(self.root / "component/TemplateCLI/Project/Sources/settings.4DSettings")
        self.assertEqual(settings.find(".//general").attrib["component_classStore_name"], "OtherSpace")
        catalog = ET.parse(self.root / "component/TemplateCLI/Project/Sources/catalog.4DCatalog")
        self.assertEqual(catalog.getroot().attrib["name"], "TemplateCLI")

    def test_readme_provenance_urls_are_not_destination_identities(self):
        readme = self.root / "README.md"
        readme.write_text(readme.read_text() + "\nhttps://github.com/miyako/4d-component-template/pull/2\n")
        self.configure()
        self.assertIn("https://github.com/miyako/4d-component-template/pull/2", readme.read_text())
        self.assertIn("component/hello-tools/", readme.read_text())


def load_script(name):
    module_spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    return module


class IconTests(unittest.TestCase):
    def setUp(self):
        self.icons = load_script("generate_icons")

    def chunk(self, kind, payload):
        import struct
        import zlib
        return (struct.pack(">I", len(payload)) + kind + payload
                + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF))

    def make_png(self, width=1, height=1, color_type=2):
        import struct
        import zlib
        channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
        ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
        chunks = [self.chunk(b"IHDR", ihdr)]
        if color_type == 3:
            chunks.append(self.chunk(b"PLTE", b"\x00\x00\x00"))
        scanline = b"\x00" + b"\x00" * (width * channels)
        chunks.extend((self.chunk(b"IDAT", zlib.compress(scanline * height)),
                       self.chunk(b"IEND", b"")))
        return b"\x89PNG\r\n\x1a\n" + b"".join(chunks)

    def svg_embedded_png(self, path):
        import base64
        svg = ET.parse(path).getroot()
        href = svg[0].attrib["{http://www.w3.org/1999/xlink}href"]
        self.assertTrue(href.startswith("data:image/png;base64,"))
        return base64.b64decode("".join(href.split(",", 1)[1].split()), validate=True)

    def test_png_validator_requires_512x512_rgba(self):
        self.icons.validate_png(self.make_png(width=512, height=512, color_type=6))
        for kwargs in ({"width": 2, "height": 1},
                       {"width": 512, "height": 512, "color_type": 2},
                       {"width": 256, "height": 256, "color_type": 6}):
            with self.subTest(**kwargs):
                with self.assertRaisesRegex(ValueError, "512x512"):
                    self.icons.validate_png(self.make_png(**kwargs))
        with self.assertRaisesRegex(ValueError, "not a PNG"):
            self.icons.validate_png(b"not a PNG")

    def test_png_is_valid_and_exact_svg_payload(self):
        name = json.loads((ROOT / "template.json").read_text())["repository"]
        resources = ROOT / "component" / name / "Resources"
        source = (ROOT / "assets" / "logo.png").read_bytes()
        self.icons.validate_png(source)
        expected_svg = self.icons.render_svg(source)
        self.assertEqual((resources / "logo.png").read_bytes(), source)
        self.assertEqual((ROOT / "assets" / "logo.svg").read_bytes(), expected_svg)
        self.assertEqual((resources / "logo.svg").read_bytes(), expected_svg)
        self.assertEqual(self.svg_embedded_png(resources / "logo.svg"), source)
