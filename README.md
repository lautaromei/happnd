# happn - A Simple Spy for Go

`happn` is a lightweight spy library for Go, designed to make testing interactions between components simple and clear. It allows you to record function calls and then verify that those calls happened as expected, including arguments and call counts.

## Purpose

In testing, it's crucial to verify that components interact correctly with their dependencies. However, traditional mocking libraries can sometimes be heavyweight, bundling assertion logic with stubbing behavior.

`happn` provides a focused solution by separating the **spy** from your test doubles (stubs, fakes, etc.). This is useful to:

*   **Decouple Spying Logic:** Keep your test stubs clean and focused on providing canned answers. `happn` handles the observation and assertion of calls, promoting a clear separation of concerns.
*   **Use Spying On-Demand:** Easily add spying capabilities to a simple stub only when you need to assert interactions. This avoids using a mock when a simple stub is all that's required for a test.

## Basic Usage

```go
package main

import "github.com/lautaromei/happnd"

type Greeter interface {
	Greet(name string) string
}

type MyGreeter struct{}

func (mg *MyGreeter) Greet(name string) string {
	return "Hello, " + name
}

type GreeterSpy struct {
	*happnd.Spy 
}

func (gs *GreeterSpy) Greet(name string) string {
	gs.WatchCall(name) 
	return "Hello, " + name 
}
```

Test File
```go
// main_test.go
package main

import (
	"testing"
	"github.com/lautaromei/happnd"
)

func TestGreeterInteraction(t *testing.T) {
	spy := happnd.NewSpy()

	greeter := &GreeterSpy{Spy: spy}

	greeter.Greet("World")
	greeter.Greet("Go")

	ok, err := happnd.Happened(
		spy.Called(greeter.Greet).WithParams("World").Once(),
		spy.Called(greeter.Greet).WithParams("Go").Once(),
	)

	if !ok {
		t.Fatalf("Not happened: %v", err)
	}
}
```

## Clean API with `struct.Called(method)`

Add a simple one-line method to each struct to get a super clean API:

```go
type Engine struct {
	*happnd.Spy
}

// One-line helper
func (e *Engine) Called(function any) *happnd.CalledFunc {
	return e.Spy.Called(function)
}

func (e *Engine) Start() error {
	e.WatchCall()
	return nil
}

type Car struct {
	*happnd.Spy
	engine *Engine
}

// One-line helper
func (c *Car) Called(function any) *happnd.CalledFunc {
	return c.Spy.Called(function)
}

func (c *Car) Drive(speed int) {
	c.WatchCall(speed)
	c.engine.Start()
}
```

### Test with the Clean API

```go
func TestCar(t *testing.T) {
	// Shared spy (explicit and verbose)
	spy := happnd.NewSpy()

	engine := &Engine{Spy: spy}
	car := &Car{Spy: spy, engine: engine}

	car.Drive(60)

	// ✨ Super clear: always use car.Called() for all methods
	ok, err := happnd.Happened(
		car.Called(car.Drive).WithParams(60).Once(),
		car.Called(engine.Start).Once(),
	)

	if !ok {
		t.Fatalf("Test failed: %v", err)
	}
}
```

### Style: Use One Component to Verify All Calls

For consistency and clarity, always call `.Called()` from the main component being tested:

```go
// ✨ Consistent style - all from car.Called()
happnd.Happened(
    car.Called(car.Drive).WithParams(60).Once(),
    car.Called(engine.Start).Once(),
    car.Called(fuel.CheckLevel).Once(),
    car.Called(dashboard.ShowSpeed).WithParams(60).Once(),
)
```

This makes it immediately clear that you're testing the `car` component and all its interactions.

### Key Design Principles

1. **One shared Spy** - Pass the same spy instance to all components
2. **One-line `Called` method** - Simple boilerplate for clean syntax
3. **Explicit over implicit** - Verbose but clear initialization

**Important:** If any method is called but not explicitly verified in `Happened`, the test will fail with an "unexpected call" error, showing the complete call graph.