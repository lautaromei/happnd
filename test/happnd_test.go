package test

import (
	"fmt"
	"testing"

	"github.com/lautaromei/happnd"
)

type Notifier interface {
	Send(message string) error
}

type EmailNotifier struct {
	*happnd.Spy
}

func (en *EmailNotifier) Send(message string) error {
	en.WatchCall(message)
	return nil
}

func TestNotificationFlow(t *testing.T) {
	notifier := &EmailNotifier{Spy: happnd.NewSpy()}

	notifier.Send("¡Bienvenido!")
	notifier.Send("Tu pedido ha sido enviado.")

	ok, err := happnd.Happened(
		notifier.Called(notifier.Send).WithParams("¡Bienvenido!").Once(),
		notifier.Called(notifier.Send).WithParams("Tu pedido ha sido enviado.").Once(),
	)

	if !ok {
		t.Fatalf("Las llamadas esperadas no ocurrieron: %v", err)
	}
}

// --- Ejemplo con una clase colaboradora ---

// MessageFormatter formatea los mensajes antes de ser enviados.
type MessageFormatter struct {
	*happnd.Spy
}

// Format crea un mensaje y registra su propia llamada.
func (mf *MessageFormatter) Format(template, name string) string {
	mf.WatchCall(template, name) // Espía la llamada a Format

	formattedMessage := fmt.Sprintf(template, name)
	return formattedMessage
}

// NotifierWithFormatter es un notificador que depende de un formateador.
type NotifierWithFormatter struct {
	*happnd.Spy
	formatter *MessageFormatter
}

// Send usa el formateador para crear el mensaje y luego espía su propia llamada.
func (n *NotifierWithFormatter) Send(template, name string) error {
	n.WatchCall(template, name) // Espía la llamada a Format

	_ = n.formatter.Format(template, name) // Llama al colaborador
	return nil
}

func TestNotificationFlow_WithFormatting(t *testing.T) {
	spy := happnd.NewSpy()
	formatter := &MessageFormatter{Spy: spy}
	notifier := &NotifierWithFormatter{Spy: spy, formatter: formatter}

	notifier.Send("¡Hola, %s!", "Mundo")

	ok, err := happnd.Happened(
		spy.Called(notifier.Send).WithParams("¡Hola, %s!", "Mundo").Once(),
		spy.Called(formatter.Format).WithParams("¡Hola, %s!", "Mundo").Once(),
	)

	if !ok {
		t.Fatalf("La cadena de llamadas esperada no ocurrió: %v", err)
	}
}
