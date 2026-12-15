//go:build !wasip1

package snowflake

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	sfast "github.com/bytebase/omni/snowflake/ast"
)

// TestASTStatementExhaustiveness ensures every statement struct in omni/snowflake/ast is
// explicitly mapped in sfStatementTags so omni upgrades cannot silently drift.
func TestASTStatementExhaustiveness(t *testing.T) {
	t.Parallel()

	pkg, err := build.Import("github.com/bytebase/omni/snowflake/ast", ".", build.FindOnly)
	if err != nil {
		t.Fatalf("locate omni/snowflake/ast: %v", err)
	}

	fset := token.NewFileSet()
	fileAST, err := parser.ParseFile(fset, filepath.Join(pkg.Dir, "parsenodes.go"), nil, 0)
	if err != nil {
		t.Fatalf("parse parsenodes.go: %v", err)
	}

	var stmtTypes []string
	for _, decl := range fileAST.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, okSpec := spec.(*ast.TypeSpec)
			if !okSpec {
				continue
			}
			if _, isStruct := ts.Type.(*ast.StructType); !isStruct {
				continue
			}
			if strings.HasSuffix(ts.Name.Name, "Stmt") {
				stmtTypes = append(stmtTypes, ts.Name.Name)
			}
		}
	}

	if len(stmtTypes) < 80 {
		t.Fatalf("expected >= 80 *Stmt types in omni/snowflake/ast, found %d", len(stmtTypes))
	}

	nameToTag := buildSFTagByName(t, filepath.Join(pkg.Dir, "nodetags.go"))
	for _, name := range stmtTypes {
		tagName := "T_" + name
		tagVal, ok := nameToTag[tagName]
		if !ok {
			t.Errorf("statement type %s has no %s NodeTag in nodetags.go", name, tagName)
			continue
		}
		cat, mapped := sfStatementTags[sfast.NodeTag(tagVal)]
		if !mapped {
			t.Errorf("omni/snowflake/ast statement %s (%s) is NOT classified in sfStatementTags", name, tagName)
			continue
		}
		if cat == StmtRead {
			switch name {
			case "SelectStmt", "SetOperationStmt", "ShowStmt", "DescribeStmt", "ExplainStmt":
			default:
				t.Errorf("unexpected statement type %s classified as StmtRead", name)
			}
		}
	}
}

func buildSFTagByName(t *testing.T, path string) map[string]int {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	out := make(map[string]int)
	val := 0
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs, okVS := spec.(*ast.ValueSpec)
			if !okVS {
				continue
			}
			for _, ident := range vs.Names {
				if ident.Name != "_" {
					out[ident.Name] = val
				}
				val++
			}
		}
	}
	return out
}
