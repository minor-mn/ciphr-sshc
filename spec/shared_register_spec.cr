require "./spec_helper"
require "file_utils"
require "../src/ciphr-sshc/shared_register"

private GET   = "\e]7520;get\a"
private YANK  = "line;#{Base64.strict_encode("hello\n")}"
private OTHER = "char;#{Base64.strict_encode("x")}"

# Yields the register, the keyboard, the screen and the path of the file.
private def with_register(timeout = 20.milliseconds, &)
  path = Path[File.tempname("register")] / "uim" / "register"
  keyboard, terminal = IO.pipe
  terminal.sync = true
  screen = IO::Memory.new
  register = Ciphr::SSHC::SharedRegister.new(keyboard, screen, path, timeout)
  begin
    yield register, terminal, screen, path
  ensure
    terminal.close
    FileUtils.rm_rf(path.parent.parent.to_s)
  end
end

private def read(io : IO, size : Int32) : String
  io.read_string(size)
end

describe Ciphr::SSHC::SharedRegister do
  it "leaves other output alone, however it is split" do
    text = "a\e[1mb\e]0;title\a\e\e]752\e]7520 \e]8;;x\e\\日本語\n"
    (1..text.bytesize).each do |size|
      with_register do |register, _, screen|
        0.step(to: text.bytesize - 1, by: size) { |i| register.output.write(text.to_slice[i, Math.min(size, text.bytesize - i)]) }
        screen.to_s.should eq text
      end
    end
  end

  it "stores and returns yanks if the terminal does not answer" do
    with_register do |register, terminal, screen, path|
      register.output.print GET
      read(register.input, 13).should eq "\e]7520;empty\a"
      screen.to_s.should eq GET
      screen.clear

      "a\e]7520;set;#{YANK}\ab\e]7520;set;#{YANK}\e\\c".each_char { |char| register.output.print char }
      screen.to_s.should eq "abc"
      File.read(path).should eq YANK
      File.info(path).permissions.value.should eq 0o600

      File.write(path, OTHER) # by an uim on this computer
      register.output.print GET
      read(register.input, 8 + OTHER.size).should eq "\e]7520;#{OTHER}\a"
      terminal.print "key"
      read(register.input, 3).should eq "key"
    end
  end

  it "leaves everything to a terminal that answers" do
    with_register(200.milliseconds) do |register, terminal, screen, path|
      register.output.print GET
      terminal.print "k\e]75"
      read(register.input, 5).should eq "k\e]75"
      terminal.print "20;#{OTHER}\a"
      read(register.input, 4 + OTHER.size).should eq "20;#{OTHER}\a"
      sleep 250.milliseconds
      register.output.print "\e]7520;set;#{YANK}\a#{GET}"
      screen.to_s.should eq "#{GET}\e]7520;set;#{YANK}\a#{GET}"
      File.exists?(path).should be_false
      terminal.print "end"
      read(register.input, 3).should eq "end"
    end
  end

  it "ignores invalid yanks and files" do
    with_register do |register, _, _, path|
      register.output.print GET
      read(register.input, 13)
      register.output.print "\e]7520;set;line;!!\a\e]7520;set;other;eA==\a"
      File.exists?(path).should be_false
      Dir.mkdir_p(path.dirname)
      File.write(path, "line;\e]")
      register.output.print GET
      read(register.input, 13).should eq "\e]7520;empty\a"
    end
  end

  it "continues after a sequence that is cut off" do
    with_register do |register, _, screen|
      register.output.print "\e]7520;set;li\e[?1049l\e]7520;set;li\n$ "
      screen.to_s.should eq "\e[?1049l\n$ "
    end
  end

  it "bounds pending get responses" do
    with_register do |register, terminal, _, _|
      (Ciphr::SSHC::SharedRegister::MAX_PENDING + 20).times { register.output.print GET }
      # At most MAX_PENDING answers queued while input is not being read.
      Ciphr::SSHC::SharedRegister::MAX_PENDING.times do
        read(register.input, 13).should eq "\e]7520;empty\a"
      end
      terminal.print "done"
      read(register.input, 4).should eq "done"
    end
  end

  it "returns the end of the input" do
    with_register do |register, terminal|
      terminal.close
      register.input.gets_to_end.should eq ""
    end
  end
end
