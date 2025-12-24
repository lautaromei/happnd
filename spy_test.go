package happnd

import (
	"strings"
	"testing"
)

// TestSubject is a simple struct to test spying on its methods.
type TestSubject struct {
	spy *Spy
}

func (ts *TestSubject) DoSomething(arg1 string, arg2 int) {
	ts.spy.WatchCall(arg1, arg2)
}

func (ts *TestSubject) DoSomethingElse() {
	ts.spy.WatchCall()
}

func (ts *TestSubject) AnotherMethod() {
	ts.spy.WatchCall()
}

func TestSpy_Happened(t *testing.T) {
	t.Run("succeeds when all expectations match", func(t *testing.T) {
		spy := &Spy{}
		subject := &TestSubject{spy: spy}
		subject.DoSomething("hello", 123)
		subject.DoSomethingElse()

		ok, err := Happened(
			spy.Called(subject.DoSomething).WithParams("hello", 123).Once(),
			spy.Called(subject.DoSomethingElse).WithParams(),
		)

		if !ok {
			t.Errorf("Expected Happened to succeed, but it failed: %v", err)
		}
		if err != nil {
			t.Errorf("Expected error to be nil, but got: %v", err)
		}
	})

	t.Run("fails on unexpected call", func(t *testing.T) {
		spy := &Spy{}
		subject := &TestSubject{spy: spy}
		subject.DoSomething("hello", 123)
		subject.DoSomethingElse() // This one is unexpected

		ok, err := Happened(
			spy.Called(subject.DoSomething).WithParams("hello", 123),
		)

		if ok {
			t.Error("Expected Happened to fail, but it succeeded")
		}
		if err == nil {
			t.Error("Expected an error, but got nil")
		} else if !strings.Contains(err.Error(), "found 1 unexpected call(s)") {
			t.Errorf("Expected error to mention 'unexpected call', but got: %v", err)
		}
	})

	t.Run("fails on missing call", func(t *testing.T) {
		spy := &Spy{}
		subject := &TestSubject{spy: spy}
		subject.DoSomething("hello", 123)

		ok, err := Happened(
			spy.Called(subject.DoSomething).WithParams("hello", 123),
			spy.Called(subject.DoSomethingElse), // This one is missing
		)

		if ok {
			t.Error("Expected Happened to fail, but it succeeded")
		}
		if err == nil {
			t.Error("Expected an error, but got nil")
		} else if !strings.Contains(err.Error(), "but it was not called") {
			t.Errorf("Expected error to mention 'not called', but got: %v", err)
		}
	})

	t.Run("fails on mismatched parameters", func(t *testing.T) {
		spy := &Spy{}
		subject := &TestSubject{spy: spy}
		subject.DoSomething("world", 456)

		ok, err := Happened(
			spy.Called(subject.DoSomething).WithParams("hello", 123),
		)

		if ok {
			t.Error("Expected Happened to fail, but it succeeded")
		}
		if err == nil {
			t.Error("Expected an error, but got nil")
		} else if !strings.Contains(err.Error(), "but it was called 0 times with those arguments") {
			t.Errorf("Expected error to mention '0 times with those arguments', but got: %v", err)
		}
		if err != nil && strings.Contains(err.Error(), "unexpected call") {
			t.Errorf("Error should not report an 'unexpected call' for a parameter mismatch: %v", err)
		}
	})

	t.Run("fails on wrong number of calls", func(t *testing.T) {
		spy := &Spy{}
		subject := &TestSubject{spy: spy}
		subject.DoSomething("hello", 123)
		subject.DoSomething("hello", 123)

		ok, err := Happened(
			spy.Called(subject.DoSomething).WithParams("hello", 123).Once(),
		)

		if ok {
			t.Error("Expected Happened to fail, but it succeeded")
		}
		if err == nil {
			t.Error("Expected an error, but got nil")
		} else if !strings.Contains(err.Error(), "expected 'DoSomething' to be called 1 time(s), but it was called 2 time(s)") {
			t.Errorf("Expected error to mention call count mismatch, but got: %v", err)
		}
		if err != nil && strings.Contains(err.Error(), "unexpected call") {
			t.Errorf("Error should not report an 'unexpected call' for a call count mismatch: %v", err)
		}
	})

	t.Run("succeeds with Times(n)", func(t *testing.T) {
		spy := &Spy{}
		subject := &TestSubject{spy: spy}
		subject.DoSomething("repeat", 0)
		subject.DoSomething("repeat", 0)
		subject.DoSomething("repeat", 0)

		ok, err := Happened(
			spy.Called(subject.DoSomething).WithParams("repeat", 0).Times(3),
		)

		if !ok {
			t.Errorf("Expected Happened to succeed with Times(3), but it failed: %v", err)
		}
	})

	t.Run("succeeds with Anything matcher", func(t *testing.T) {
		spy := &Spy{}
		subject := &TestSubject{spy: spy}
		subject.DoSomething("any string", 999)

		ok, err := Happened(
			spy.Called(subject.DoSomething).WithParams(Anything, 999),
		)

		if !ok {
			t.Errorf("Expected Happened to succeed with Anything matcher, but it failed: %v", err)
		}
	})
}

func TestSpy_ClearAndTotalCalls(t *testing.T) {
	spy := NewSpy()
	subject := &TestSubject{spy: spy}

	if spy.TotalCalls() != 0 {
		t.Errorf("Expected 0 total calls for a new spy, but got %d", spy.TotalCalls())
	}

	subject.DoSomething("a", 1)
	subject.DoSomethingElse()

	if spy.TotalCalls() != 2 {
		t.Errorf("Expected 2 total calls, but got %d", spy.TotalCalls())
	}

	spy.Clear()

	if spy.TotalCalls() != 0 {
		t.Errorf("Expected 0 total calls after Clear(), but got %d", spy.TotalCalls())
	}
}

// --- Structs for nested call with struct param test ---

type CustomData struct {
	ID   int
	Name string
}

type InnerService struct {
	spy *Spy
}

func (is *InnerService) ProcessData(data CustomData) {
	is.spy.WatchCall(data)
}

type OuterService struct {
	spy   *Spy
	inner *InnerService
}

func (os *OuterService) PerformAction() {
	os.spy.WatchCall() // Watch the outer call
	data := CustomData{ID: 1, Name: "Test Data"}
	os.inner.ProcessData(data)
}

func TestSpy_Happened_WithNestedCallAndStructParam(t *testing.T) {
	t.Run("succeeds when nested call with struct param is expected correctly", func(t *testing.T) {
		spy := &Spy{}
		inner := &InnerService{spy: spy}
		outer := &OuterService{spy: spy, inner: inner}

		outer.PerformAction()

		expectedData := CustomData{ID: 1, Name: "Test Data"}
		ok, err := Happened(
			spy.Called(outer.PerformAction).Once(),
			spy.Called(inner.ProcessData).WithParams(expectedData).Once(),
		)

		if !ok {
			t.Errorf("Expected Happened to succeed, but it failed: %v", err)
		}
	})

	t.Run("fails when struct param does not match", func(t *testing.T) {
		spy := &Spy{}
		inner := &InnerService{spy: spy}
		outer := &OuterService{spy: spy, inner: inner}
		outer.PerformAction()

		wrongData := CustomData{ID: 99, Name: "Wrong Data"}
		ok, _ := Happened(
			spy.Called(inner.ProcessData).WithParams(wrongData).Once(),
		)

		if ok {
			t.Error("Expected Happened to fail due to struct mismatch, but it succeeded")
		}
	})
}
