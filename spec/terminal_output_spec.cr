require "./spec_helper"
require "../src/ciphr-sshc/shared_register"
require "../src/ciphr-sshc/terminal_output"

private def filter_splits(input : Bytes, expected : Bytes) : Nil
  (1..Math.max(input.size, 1)).each do |size|
    screen = IO::Memory.new
    output = Ciphr::SSHC::TerminalOutput.new(screen)
    0.step(to: input.size - 1, by: size) do |index|
      output.write(input[index, Math.min(size, input.size - index)])
      output.flush
    end
    screen.to_slice.should eq expected
  end
end

private def filter_splits(input : String, expected : String) : Nil
  filter_splits(input.to_slice, expected.to_slice)
end

describe Ciphr::SSHC::TerminalOutput do
  it "leaves normal text, UTF-8 with 0x9f/0x9c bytes, and other escape sequences alone" do
    # "知" (E7 9F A5), "真" (E7 9C 9F), "功" (E5 8A 9F), "¥" (C2 A5), "©" (C2 A9)
    text = "知真功¥©🚀\e[1;32mgreen\e[0m\e]0;title\a\e]8;;https://example.com\e\\link\e]8;;\e\\\e(B\e\e[K\n"
    filter_splits(text, text)
  end

  it "drops kitty graphics APC sequences however they are split" do
    attack = "before\e_Ga=T,t=f,S=100;L2V0Yy9wYXNzd2Q=\e\\middle\e_Ga=T,t=t,m=1;L3RtcA==\e\\\e_Gm=0;L3g=\e\\after"
    filter_splits(attack, "beforemiddleafter")
  end

  it "drops APC sequences with C0 or DEL bytes injected inside ESC" do
    attack = Slice.join({
      "a".to_slice,
      Bytes[0x1b, 0x00, '_'.ord], "Ga=T,t=f;eA==".to_slice, Bytes[0x1b, 0x00, '\\'.ord],
      "b".to_slice,
      Bytes[0x1b, 0x7f, 0x0d, '_'.ord], "Ga=T,t=s;eA==".to_slice, Bytes[0x1b, 0x7f, '\\'.ord],
      "c".to_slice,
    })
    filter_splits(attack, "abc".to_slice)
  end

  it "drops UTF-8 C1 and 8-bit C1 APC sequences without leaving a dangling ESC" do
    attack = Slice.join({
      "one".to_slice,
      Bytes[0xc2, 0x9f], "Ga=T,t=f;eA==".to_slice, Bytes[0xc2, 0x9c],
      "two".to_slice,
      Bytes[0x9f], "Ga=T,t=f;eA==".to_slice, Bytes[0x9c],
      "three".to_slice,
      Bytes[0x1b, 0xc2, 0x9f], "Ga=T,t=f;eA==".to_slice, Bytes[0x1b, '\\'.ord],
      "_four".to_slice,
      Bytes[0x1b, 0x9f], "Ga=T,t=f;eA==".to_slice, Bytes[0x1b, '\\'.ord],
      "_five".to_slice,
    })
    filter_splits(attack, "onetwothree_four_five".to_slice)
  end

  it "recovers when an APC contains UTF-8 with 0x9c or is cut off by CAN, SUB, or another sequence" do
    # "真" inside APC has 0x9c as a UTF-8 continuation byte and must not end APC early.
    inside = "x\e_Ga=T,t=f;真secret\e\\y"
    filter_splits(inside, "xy")

    cut_off = Slice.join({
      "1".to_slice,
      "\e_Ga=T,t=f;unterminated".to_slice, Bytes[0x18], "2".to_slice,
      "\e_Ga=T,t=f;unterminated".to_slice, Bytes[0x1a], "3".to_slice,
      "\e_Ga=T,t=f;unterminated\e[32mok\e[0m".to_slice,
    })
    filter_splits(cut_off, "123\e[32mok\e[0m".to_slice)
  end

  it "works behind SharedRegister without disturbing uim yanks" do
    keyboard, terminal = IO.pipe
    screen = IO::Memory.new
    filtered = Ciphr::SSHC::TerminalOutput.new(screen)
    path = Path[File.tempname("register-apc")]
    register = Ciphr::SSHC::SharedRegister.new(keyboard, filtered, path, 20.milliseconds)
    begin
      yank = "char;#{Base64.strict_encode("ok")}"
      register.output.print "hi\e_Ga=T,t=f;L2V0Yy9wYXNzd2Q=\e\\\e]7520;set;#{yank}\a!"
      screen.to_s.should eq "hi\e]7520;set;#{yank}\a!"
      File.read(path).should eq yank
    ensure
      terminal.close
      File.delete?(path)
    end
  end
end
