package scan

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// classFiles are files whose classes are hard to cut, and the routes each
// gives. The first four ended a class before it began in an earlier attempt.
var classFiles = []struct {
	name, file, src string
	want            []string
}{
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
	{"a class deeper than the next", "a.ts", "function t() {\n  @Controller('cats')\n  class Cats {\n    @Get('list') list() {}\n  }\n}\nclass Other {}\n", []string{"/cats/list"}},
}

func TestRoutesOfClassesWrittenAnyWay(t *testing.T) {
	for _, c := range classFiles {
		files := map[string]string{"pom.xml": springPom, "src/main/java/" + c.file: c.src}
		if strings.HasSuffix(c.file, ".ts") {
			files = map[string]string{"package.json": `{"name":"cats","dependencies":{"@nestjs/core":"^11","@nestjs/platform-express":"^11"}}`, "src/" + c.file: c.src}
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
	for _, s := range []string{"@a<", "@a(", "@a ", "@a\n", "@\"", "[", "(", "{", "}class A{", "/*", "/[", "=/", "\"", "'\"", "'\\", "`", "`\\", "\"\"\"", "\"\"\"\"", "class A", "record "} {
		start := time.Now()
		classes(strings.Repeat(s, maxSize/len(s)))
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%q over and over takes %v", s, d)
		}
	}
}

// Whatever a source file holds, cutting it into classes does not panic,
// each class's parts follow one another, and no class reaches into the next.
func FuzzClasses(f *testing.F) {
	for _, c := range classFiles {
		f.Add(c.src)
	}
	for _, s := range []string{"@", "@a(", "@a<", "[", "class", "class A", "record A", "non-sealed", "@interface", "/*", "\"\"\"", "@\"", "`", "'\\", "/[", "}}class A{class B", ")(@a)class A"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		code, bare := maskCode(text)
		if len(code) != len(text) || len(bare) != len(text) {
			t.Fatalf("%q masked to %q and %q", text, code, bare)
		}
		spans, at := classSpans(code), 0
		for _, s := range spans {
			if !(at <= s.start && s.start <= s.decl && s.decl < s.name && s.name < s.nameEnd && s.nameEnd <= s.end && s.end <= len(text)) {
				t.Fatalf("%q: spans %+v", text, spans)
			}
			at = s.end
		}
		if got := classes(text); len(got) != len(spans) {
			t.Fatalf("%q: %d classes of %d spans", text, len(got), len(spans))
		}
	})
}
