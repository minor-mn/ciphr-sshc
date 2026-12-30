require "./spec_helper"
require "../src/ciphr-sshc/config"

private CONFIG = Ciphr::SSHC::Config.new(<<-YAML)
  # A comment
  - Host: example
    HostName: example.com
    Port: 2222
    User: me
    IdentityFile: ~/.ssh/example
    IdentitiesOnly: yes
    ForwardAgent: no
    ServerAliveInterval: 60
    ServerAliveCountMax: 5
    SharedRegister: no
    HTTP3: yes
  - Host: [web1, web2]
    identityfile: [/keys/a, /keys/b]
    SharedRegister: yes
  - Host: "*.test !old.test"
    User: tester
  - Host: "*"
    Port: 22
    User: someone
    IdentityFile: /keys/all
  YAML

describe Ciphr::SSHC::Config do
  it "returns the options of a host" do
    host = CONFIG.find("example")
    host.hostname.should eq "example.com"
    host.port.should eq 2222
    host.user.should eq "me"
    host.identity_files.should eq [(Path.home / ".ssh" / "example").to_s, "/keys/all"]
    {host.server_alive_interval, host.server_alive_count}.should eq({60, 5})
    host.shared_register.should be_false
    host.ignored.should eq ["forwardagent"]
    CONFIG.find("web1").shared_register.should be_true
    CONFIG.find("other").shared_register.should be_nil
    host.http3.should be_true
    CONFIG.find("web1").http3.should be_false
  end

  it "matches several names and patterns" do
    CONFIG.find("web2").identity_files.should eq ["/keys/a", "/keys/b", "/keys/all"]
    CONFIG.find("new.test").user.should eq "tester"
    CONFIG.find("old.test").user.should eq "someone"
    CONFIG.find("other").hostname.should eq "other"
  end

  it "lists the hosts without patterns" do
    CONFIG.hosts.map(&.name).should eq ["example", "web1"]
  end

  it "accepts a missing or empty file" do
    Ciphr::SSHC::Config.load("/nonexistent/config.yml").hosts.should be_empty
    {"", "# nothing\n", "[]"}.each do |yaml|
      config = Ciphr::SSHC::Config.new(yaml)
      config.hosts.should be_empty
      host = config.find("example.com")
      {host.hostname, host.port, host.user, host.identity_files}.should eq({"example.com", nil, nil, [] of String})
    end
  end

  it "rejects invalid files" do
    {"Host: a", "- a", "- User: me", "- Host:", "- Host: a\n  Port: {}", "- Host: [", "- Host: a\n  Port: []"}.each do |yaml|
      expect_raises(Ciphr::SSHC::Config::Error) { Ciphr::SSHC::Config.new(yaml) }
    end
    {"0", "x", "65536"}.each do |port|
      config = Ciphr::SSHC::Config.new("- Host: a\n  Port: #{port}")
      expect_raises(Ciphr::SSHC::Config::Error, "invalid Port of a") { config.find("a") }
    end
    config = Ciphr::SSHC::Config.new("- Host: a\n  SharedRegister: maybe")
    expect_raises(Ciphr::SSHC::Config::Error, "invalid SharedRegister of a") { config.find("a") }
    config = Ciphr::SSHC::Config.new("- Host: a\n  HTTP3: maybe")
    expect_raises(Ciphr::SSHC::Config::Error, "invalid HTTP3 of a") { config.find("a") }
  end
end
