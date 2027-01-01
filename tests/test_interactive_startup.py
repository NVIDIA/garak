from garak.interactive import GarakTerminal


def test_terminal_starts():
    terminal = GarakTerminal()
    assert terminal.prompt == "garak> ", "terminal should start at the default prompt"
