package pt.ua.si.quackchat.client;

import java.io.PrintStream;

/**
 * Prints the chat for both client threads and manages the "> " input
 * prompt (decision D13).
 *
 * The prompt is shown only in a real terminal. When text arrives while the
 * prompt is waiting, the text starts with a carriage return so it replaces
 * the prompt line, and the prompt is shown again below it. Methods are
 * synchronized so output from the two threads never interleaves.
 */
final class ChatOutput {
    private static final String PROMPT = "> ";

    private final boolean terminal;

    // True while "> " is on screen and no line has been entered after it.
    private boolean promptShown;

    /**
     * @param terminal whether the client runs in a real terminal; without
     *                 one (piped input, IntelliJ) no prompt is printed
     */
    ChatOutput(boolean terminal) {
        this.terminal = terminal;
    }

    /**
     * Shows the prompt before the command thread waits for a line.
     */
    synchronized void prompt() {
        if (terminal) {
            System.out.print(PROMPT);
            System.out.flush();
            promptShown = true;
        }
    }

    /**
     * Records that a line was entered, so the prompt is no longer on screen.
     */
    synchronized void promptTaken() {
        promptShown = false;
    }

    /**
     * Shows incoming text, such as a verified message, and the prompt again
     * if it was waiting.
     */
    synchronized void incoming(String text) {
        show(System.out, text, true);
    }

    /**
     * Same as {@link #incoming(String)}, on the error stream.
     */
    synchronized void incomingError(String text) {
        show(System.err, text, true);
    }

    /**
     * Shows a final line, such as a disconnect, without a new prompt.
     */
    synchronized void last(String text) {
        show(System.out, text, false);
    }

    private void show(PrintStream stream, String text, boolean promptAgain) {
        if (!promptShown) {
            stream.println(text);
            return;
        }

        // Return to the start of the prompt line and write over "> ".
        stream.println("\r" + text);

        if (promptAgain) {
            stream.print(PROMPT);
            stream.flush();
        } else {
            promptShown = false;
        }
    }
}
