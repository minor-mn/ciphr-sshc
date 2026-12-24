require "./spec_helper"
require "../src/ciphr-sshc/menu"

# Returns the choice after each of *keys* was read separately, and the output.
private def choose(*keys, lines = %w(a b c), columns = 80, rows = 24) : {Int32?, String}
  input, keyboard = IO.pipe
  keyboard.sync = true
  output = IO::Memory.new
  result = Channel(Int32?).new
  spawn { result.send(Ciphr::SSHC::Menu.new(lines, input, output, columns, rows).choose) }
  keys.each do |key|
    keyboard.print key
    sleep 5.milliseconds
  end
  keyboard.close
  {result.receive, output.to_s}
end

describe Ciphr::SSHC::Menu do
  it "chooses with the arrow keys and Enter" do
    choose("\r")[0].should eq 0
    choose("\e[B", "\e[B", "\e[A", "\r")[0].should eq 1
    choose("\eOB\eOB\r")[0].should eq 2
    choose("\e[A\r")[0].should eq 2
    choose("\e[B\e[B\e[B\r")[0].should eq 0
    choose("x\e[C\e[1;5B\e[B\r")[0].should eq 1
  end

  it "can be left" do
    {"\e", "q", "\u{3}"}.each { |key| choose("\e[B", key)[0].should be_nil }
    choose[0].should be_nil
  end

  it "scrolls and shortens lines to the size of the terminal" do
    lines = (0..9).map { |i| "line #{i} is long" }
    index, output = choose("\e[B" * 5, "\r", lines: lines, columns: 10, rows: 4)
    index.should eq 5
    screen = output.split("\e[3A")[-2]
    screen.gsub(/\e\[[0-9]*[a-zA-Z]|\r/, "").should eq "  line 3 \n  line 4 \n> line 5 \n"
  end
end
