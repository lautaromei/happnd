package happnd

import (
	"fmt"
	"path"
	"reflect"
)

func (s *Spy) Struct(st any) *StructAssertion {
	t := reflect.TypeOf(st)
	if t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return &StructAssertion{
			err: fmt.Errorf("Struct() expects a struct, but received a value of type %T", st),
		}
	}

	pkgName := path.Base(t.PkgPath())
	componentName := fmt.Sprintf("%s.%s", pkgName, t.Name())

	return &StructAssertion{callerComponent: componentName, spy: s}
}

type StructAssertion struct {
	callerComponent string
	err             error
	spy             *Spy
}

func (sa *StructAssertion) Called(function any) *CalledFunc {
	if sa.err != nil {
		return &CalledFunc{err: sa.err}
	}

	cf := sa.spy.Called(function)
	if cf.err != nil {
		return cf
	}

	cf.callerComponent = sa.callerComponent
	return cf
}
