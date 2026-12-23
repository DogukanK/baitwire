package scan

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type classFile struct {
	name, file, src string
	want            []string
}

// classFiles are files whose classes are hard to cut, and the routes each
// gives. The first four ended a class before it began in an earlier attempt.
var classFiles = []classFile{
	{"a one-line DTO above a controller", "A.java", "@Data class Dto { }\n\n@RestController\n@RequestMapping(\"/api/r\")\nclass R {\n  @GetMapping(\"/{id}\") String x() { return null; }\n}\n", []string{"/api/r/{id}"}},
	{"a Kotlin data class above a controller", "A.kt", "@Serializable data class Dto(val a: Int)\n@RestController\n@RequestMapping(\"/api/r\")\nclass R {\n  @GetMapping(\"/{id}\") fun x() = 1\n}\n", []string{"/api/r/{id}"}},
	{"a NestJS service above a controller", "a.ts", "@Injectable() export class S {}\n@Controller('cats')\nexport class Cats {\n  @Get('list')\n  list() {}\n}\n", []string{"/cats/list"}},
	{"a record with a nested one-line DTO", "A.java", "@RestController\n@RequestMapping(\"/a\")\npublic record R(Svc svc) {\n  @Data static class Dto { }\n  @GetMapping(\"/b\") String b() { return null; }\n  @GetMapping(\"/c\") String c() { return null; }\n}\n", []string{"/a/b", "/a/c"}},

	{"all on one line", "A.java", "@RestController @RequestMapping(\"/api/comments\") public class C {\n  @GetMapping(\"/{id}\") String x() { return null; }\n}\n", []string{"/api/comments/{id}"}},
	{"the paths on the methods", "A.java", "@RestController public class C {\n  @GetMapping(\"/api/comments\") String x() { return null; }\n}\n", []string{"/api/comments"}},
	{"one line in Kotlin", "A.kt", "@RestController @RequestMapping(\"/api/comments\") class C(private val s: S) {\n  @GetMapping(\"/{id}\") fun x() = 1\n}\n", []string{"/api/comments/{id}"}},
	{"one line in NestJS", "a.ts", "@Controller('cats') export class Cats {\n  @Get('list') list() {}\n}\n", []string{"/cats/list"}},
	{"a decorator between export and class", "a.ts", "export @Controller('cats') class Cats {\n  @Get('list') list() {}\n}\n", []string{"/cats/list"}},
	{"a decorator with type arguments", "a.ts", "@Controller('cats')\n@Extra<Cat, Map<string, Cat[]>>({ a: 1 })\nexport class Cats {\n  @Get('list') list() {}\n}\n", []string{"/cats/list"}},
	{"a whole file on one line", "A.java", "package a; import b.C; @Data class D { } @RestController @RequestMapping(\"/a\") class R { @GetMapping(\"/b\") String b() { return null; } } @Data class E { }", []string{"/a/b"}},
	{"a one-line class last", "A.java", "@RestController @RequestMapping(\"/a\") class R {\n  @GetMapping(\"/b\") String b() { return null; }\n}\n@Data class Dto { }", []string{"/a/b"}},
	{"several controllers in a row", "A.java", "@RestController @RequestMapping(\"/a\") class A { @GetMapping(\"/x\") int x() { return 1; } }\n@Data class Dto { }\n@RestController @RequestMapping(\"/b\") class B { @GetMapping(\"/x\") int x() { return 1; } }\n@RestController class C { @GetMapping(\"/c\") int x() { return 1; } }\n", []string{"/a/x", "/b/x", "/c"}},
	{"bodiless Kotlin classes on one line", "A.kt", "@A class X @RestController @RequestMapping(\"/a\") class R { @GetMapping(\"/b\") fun b() = 1 }\n@B object O\n", []string{"/a/b"}},
	{"class and { in an annotation", "A.java", "@Api(tags = {\"class X {\", \"(\"}, type = Foo.class) @RestController\n@RequestMapping(value = {\"/a\"}) @Doc(\"}} class Y {\") class R {\n  @GetMapping(\"/b\") String b() { return null; }\n}\n", []string{"/a/b"}},
	{"a class in an annotation's arguments", "a.ts", "@Controller('cats') @UseGuards(class Guard { ok() { return true } }) export class Cats {\n  @Get('list') list() {}\n}\n", []string{"/cats/list"}},
	{"a class in a string", "A.java", "@RestController @RequestMapping(\"/a\") class R {\n  String s = \"@RestController class X {\";\n  String t = \"\"\"\n@RestController\nclass Y {{{ \" \"\"\";\n  char c = '\"', d = '{';\n  @GetMapping(\"/b\") String b() { return null; }\n}\n", []string{"/a/b"}},
	{"comments between annotation and class", "A.java", "@RestController // was class Old {\n@RequestMapping(\"/a\") /* @RequestMapping(\"/old\")\nclass Older { */ public /* ' */ class R {\n  @GetMapping(\"/b\") String b() { return null; }\n}\n", []string{"/a/b"}},
	{"nested classes with lambdas above", "A.kt", "@RestController @RequestMapping(\"/a\") class R(val f: () -> Unit = {}) {\n  @Data class In(val x: Int)\n  @Data class In2 { }\n  @GetMapping(\"/b\") fun b() = 1\n}\n", []string{"/a/b"}},
	{"nested classes in Java", "A.java", "@RestController @RequestMapping(\"/a\") class R {\n  @Data static class In { @Data static class Deeper { } }\n  @ResponseStatus(HttpStatus.NOT_FOUND) static class Gone extends RuntimeException { }\n  record Page(int n) { }\n  @GetMapping(\"/b\") String b() { return null; }\n}\n", []string{"/a/b"}},
	{"record as a variable's name", "A.java", "@RestController @RequestMapping(\"/a\") class R {\n  @GetMapping(\"/b\") String b(Object record) {\n    if (x &&\n      record instanceof Foo (var y)) { }\n    record = null;\n    return null;\n  }\n}\n", []string{"/a/b"}},
	{"qualified names", "A.java", "@org.springframework.web.bind.annotation.RestController @org.springframework.web.bind.annotation.RequestMapping(\"/a\") class R {\n  @org.springframework.web.bind.annotation.GetMapping(\"/b\") String b() { return null; }\n}\n", []string{"/a/b"}},
	{"an annotation type first", "A.java", "@Target(TYPE) public @interface Mark { }\n@RestController @RequestMapping(\"/a\") non-sealed class R {\n  @GetMapping(\"/b\") String b() { return null; }\n}\n", []string{"/a/b"}},
	{"a brace in a regular expression", "a.ts", "const open = /[/'\"]\\/{/;\nconst half = a / b;\n@Controller('cats') export class Cats {\n  @Get('list') list() {}\n}\n@Controller('dogs') export class Dogs {\n  @Get('list') list() {}\n}\n", []string{"/cats/list", "/dogs/list"}},
	{"an object after a Kotlin class without a body", "A.kt", "data class Dto(val a: Int)\nobject O {\n  @RestController @RequestMapping(\"/a\") class R {\n    @GetMapping(\"/b\") fun b() = 1\n  }\n}\n", []string{"/a/b"}},
	{"a class deeper than the next", "a.ts", "function t() {\n  @Controller('cats')\n  class Cats {\n    @Get('list') list() {}\n  }\n}\nclass Other {}\n", []string{"/cats/list"}},
}

// maskedFiles hold a string, comment or regular expression that, read
// wrongly, hides the classes after it or gives their routes to another.
// The routes wanted are the app's, and those scan gave before it blanked
// strings, but for five it read wrongly then too: the Kotlin raw string, nested
// comments and name in backticks, and C#'s doubled braces and two-brace raw string.
var maskedFiles = []classFile{
	{"a template in a template", "a.ts", "const page = (u) => `\n  <a href=\"${u ? `https://${u}` : '#'}\">\n`;\n" + cats, []string{"/cats/list"}},
	{"a quote in a template in a template", "a.ts", "const hi = (n) => `Hi ${n ? `don't` : ''} there`;\n" + cats, []string{"/cats/list"}},
	{"braces and comments in a template's code", "a.ts", "const t = `${[1].map((x) => { return { a: `}${x}` } /* ` } */ })} {`;\n" + cats, []string{"/cats/list"}},
	{"a regular expression in a template's code", "a.ts", "const t = `${s.replace(/[`}]/g, '')}`;\n" + cats, []string{"/cats/list"}},
	{"an escaped ${", "a.ts", "const t = `\\${ {`;\n" + cats, []string{"/cats/list"}},
	{"a template that never ends its code", "a.ts", "const t = `${ {`;\n" + cats, []string{"/cats/list"}},
	{"a regular expression after return", "a.ts", "function f(s) { return /`/.test(s); }\n" + cats, []string{"/cats/list"}},
	{"a regular expression after =>", "a.ts", "const f = (s) => /[`]/.test(s);\n" + cats, []string{"/cats/list"}},
	{"a comment's mark in a set", "a.ts", "const f = (s) => /[/*]/.test(s);\n" + cats, []string{"/cats/list"}},
	{"a regular expression after other words", "a.ts", "function* g(s) { yield /`/; typeof /`/; void /`/; if (s) s(); else /`/.test(s); }\n" + cats, []string{"/cats/list"}},
	{"a division after a non-null !", "a.ts", "const f = a! / b; const g = `/`;\n" + cats, []string{"/cats/list"}},
	{"divisions after a call's and an index's non-null !", "a.ts", "const f = a()! / b[0]! / c; const g = `/`;\n" + cats, []string{"/cats/list"}},
	{"a regular expression after a real !", "a.ts", "function f(s) { if (!/`/.test(s) && !(!/`/.test(s))) return!/`/.test(s); }\n" + cats, []string{"/cats/list"}},
	{"a regular expression after a condition", "a.ts", "if (s) /`/.test(s);\nwhile (f(s, (1))) /`/.test(s);\nfor (const x of `${(y)}`) /`/.test(x);\n" + cats, []string{"/cats/list"}},
	{"a division after a call", "a.ts", "const f = (a) / b + x.if(a) / b; const g = `/`;\n" + cats, []string{"/cats/list"}},
	{"divisions", "a.ts", "const half = (a.return / 2) + `/${a / 2}`.length / 2;\n" + cats, []string{"/cats/list"}},

	{"a string in a Kotlin string's code", "A.kt", kotlinWith(`fun h(u: String): String { return "${u.removePrefix("https://")}/z" }`), []string{"/a/x", "/b/y"}},
	{"a comment's mark in a Kotlin string's code", "A.kt", kotlinWith(`val all = "${base("/api/*")}"`), []string{"/a/x", "/b/y"}},
	{"code in a Kotlin raw string", "A.kt", kotlinWith("val q = \"\"\"\\ {\"a\": \"${f(\"\"\"}{\"\"\", '}', \"//\")}\"}\"\"\"\"\n"), []string{"/a/x", "/b/y"}},
	{"nested comments in Kotlin", "A.kt", kotlinWith("/* a /* b */ class Old { */"), []string{"/a/x", "/b/y"}},
	{"a Kotlin comment that opens two and closes one", "A.kt", kotlinWith("/* see /api/* */"), []string{"/a/x", "/b/y"}},
	{"a name in backticks", "A.kt", kotlinWith("fun `don't { do`() = 1"), []string{"/a/x", "/b/y"}},
	{"a comment in Java does not nest", "A.java", "/* a /* b */\n@RestController\n@RequestMapping(\"/a\")\nclass R {\n  @Value(\"${x:\") String s;\n  String t = \"\"\"\n    \\\"\"\" { ${ \"\"\";\n  @GetMapping(\"/b\") String b() { return null; }\n}\n/* c */\n", []string{"/a/b"}},

	{"a string in a C# string's code", "O.cs", csharpWith(`$"{u.Replace("https://", "")}"`), []string{"/api/o/i"}},
	{"a verbatim C# string with code", "O.cs", csharpWith(`$@"C:\{f("//", @"\")}\"`), []string{"/api/o/i"}},
	{"the marks of a verbatim string the other way", "O.cs", csharpWith(`@$"C:\{f("//")}\"`), []string{"/api/o/i"}},
	{"a verbatim C# string that begins with a quote", "O.cs", csharpWith(`@"""x"" y"`), []string{"/api/o/i"}},
	{"a verbatim C# string with code that begins with a quote", "O.cs", csharpWith(`$@"""{f("//")}"" y"`), []string{"/api/o/i"}},
	{"braces written twice in C#", "O.cs", csharpWith(`$"{{ {f("//")} {{{f("/*")}}} {{"`), []string{"/api/o/i"}},
	{"a raw C# string with code", "O.cs", csharpWith("$\"\"\"\n  \"{f(\"//\")}\" /*\n  \"\"\""), []string{"/api/o/i"}},
	{"a raw C# string whose code takes two braces", "O.cs", csharpWith("$$\"\"\"\"\n  { \"\"\" {{f(\"//\")}} '\n  \"\"\"\""), []string{"/api/o/i"}},
}

const cats = "@Controller('cats')\nexport class Cats {\n  @Get('list') list() { return `x`; }\n}\n"

// kotlinWith is a file of two controllers with member in the first.
func kotlinWith(member string) string {
	return "@RestController\n@RequestMapping(\"/a\")\nclass A {\n  @GetMapping(\"/x\") fun x() = 1\n  " + member + "\n}\n" +
		"@RestController\n@RequestMapping(\"/b\")\nclass B {\n  @GetMapping(\"/y\") fun y() = \"y\"\n}\n/* end */\n"
}

// csharpWith is a file with value in a class above a controller.
func csharpWith(value string) string {
	return "public class H\n{\n  string S(string u) { return " + value + "; }\n}\n" +
		"[ApiController]\n[Route(\"api/o\")]\npublic class OController : ControllerBase\n{\n  [HttpGet(\"i\")] public string I() => \"i\";\n}\n/* end */\n"
}

func TestRoutesOfClassesWrittenAnyWay(t *testing.T) {
	for _, c := range slices.Concat(classFiles, maskedFiles) {
		files := map[string]string{"pom.xml": springPom, "src/main/java/" + c.file: c.src}
		switch filepath.Ext(c.file) {
		case ".ts":
			files = map[string]string{"package.json": `{"name":"cats","dependencies":{"@nestjs/core":"^11","@nestjs/platform-express":"^11"}}`, "src/" + c.file: c.src}
		case ".cs":
			files = map[string]string{"Api.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`, c.file: c.src}
		}
		if p := inspectDir(t, app(t, files)); !slices.Equal(p.Routes, c.want) {
			t.Errorf("%s: routes %v, want %v", c.name, p.Routes, c.want)
		}
	}
}

// C# shares the cutting: attributes on the class's line, a verbatim string
// that ends in a backslash, and records beside the controllers.
func TestCSharpClassesOnOneLine(t *testing.T) {
	src := "namespace Acme;\npublic record struct Point(int X);\npublic static class P { const string Dir = @\"C:\\{\"; }\n" +
		"[ApiController] [Route(\"api/[controller]\")] public class OrdersController : ControllerBase {\n  [HttpGet(\"{id}\")] public int Get(int id) => 1;\n}\npublic record class Dto(int Id);\n"
	p := inspectDir(t, app(t, map[string]string{"Api.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`, "OrdersController.cs": src}))
	if !slices.Equal(p.Routes, []string{"/api/orders/{id}"}) {
		t.Errorf("routes %v", p.Routes)
	}
}

// A file at scan's size limit that opens the same mark over and over is
// read once, not once for each: the slowest takes a fraction of a second.
func TestClassesReadALargeFileOnce(t *testing.T) {
	for _, s := range []string{"@a<", "@a(", "@a ", "@a\n", "@\"", "[", "(", "{", "}class A{", "/*", "/[", "=/", "\"", "'\"", "'\\", "`", "`\\", "\"\"\"", "\"\"\"\"", "class A", "record ", "`${", "${`", "\"${", "$\"{", "$\"\"\"{", "$@\"{", "\"\"\"${", "return /", "=>/", "/*/", "{\"", "$", "`${'"} {
		for _, ext := range classExts {
			start := time.Now()
			classes(strings.Repeat(s, maxSize/len(s)), ext)
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("%q over and over in %s takes %v", s, ext, d)
			}
		}
	}
	for ext, s := range map[string]string{".kt": strings.Repeat("\"${", maxNesting-1), ".ts": strings.Repeat("`${", maxNesting-1), ".cs": strings.Repeat("$\"{", maxNesting-1)} {
		start := time.Now()
		classes(s+strings.Repeat("*/", (maxSize-len(s))/2), ext)
		d := time.Since(start)
		t.Logf("strings that never end, one in the other, in %s: %v", ext, d)
		if d > 10*time.Second {
			t.Errorf("strings that never end in %s take %v", ext, d)
		}
	}
	up, down := "", "" // C#'s raw strings, each longer or shorter than the one before it
	for n := 3; len(up) < maxSize; n++ {
		q := strings.Repeat("\"", n) + "a "
		up, down = up+q, q+down
	}
	for _, s := range []string{up, down, strings.Repeat("\"", maxSize-1) + "a"} {
		start := time.Now()
		classes(s, ".cs")
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("raw strings of every length take %v", d)
		}
	}
}

// classExts are one extension of each language classes reads.
var classExts = []string{".java", ".kt", ".cs", ".ts"}

// Whatever a source file holds, cutting it into classes does not panic,
// each class's parts follow one another, and no class reaches into the next.
func FuzzClasses(f *testing.F) {
	for _, c := range slices.Concat(classFiles, maskedFiles) {
		f.Add(c.src)
	}
	for _, s := range []string{"@", "@a(", "@a<", "[", "class", "class A", "record A", "non-sealed", "@interface", "/*", "\"\"\"", "@\"", "`", "'\\", "/[", "}}class A{class B", ")(@a)class A"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		for _, ext := range classExts {
			code, bare := maskCode(text, ext)
			if len(code) != len(text) || len(bare) != len(text) {
				t.Fatalf("%s: %q masked to %q and %q", ext, text, code, bare)
			}
			spans, at := classSpans(code), 0
			for _, s := range spans {
				if !(at <= s.start && s.start <= s.decl && s.decl < s.name && s.name < s.nameEnd && s.nameEnd <= s.end && s.end <= len(text)) {
					t.Fatalf("%s: %q: spans %+v", ext, text, spans)
				}
				at = s.end
			}
			if got := classes(text, ext); len(got) != len(spans) {
				t.Fatalf("%s: %q: %d classes of %d spans", ext, text, len(got), len(spans))
			}
		}
	})
}
