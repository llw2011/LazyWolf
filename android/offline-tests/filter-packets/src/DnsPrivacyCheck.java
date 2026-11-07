package local.lazywolf.client.vpn.filter;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Set;

/** Packet-level policy checks; a blocked lookup must work without Android's resolver. */
public final class DnsPrivacyCheck {
    private static int checks;
    private static void check(boolean pass, String why) { checks++; if (!pass) throw new AssertionError(why); }
    private static byte[] wireName(String name) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (String label : name.split("\\.")) {
            byte[] text = label.getBytes(StandardCharsets.US_ASCII);
            bytes.write(text.length); bytes.write(text);
        }
        bytes.write(0); return bytes.toByteArray();
    }
    private static byte[] question(String name) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeShort(0x1234); out.writeShort(0x0100); out.writeShort(1);
        out.writeShort(0); out.writeShort(0); out.writeShort(0);
        out.write(wireName(name)); out.writeShort(1); out.writeShort(1);
        return bytes.toByteArray();
    }
    private static byte[] alias(String target, int type) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        byte[] query = question("allowed.example"); query[2]=(byte)0x81;query[3]=(byte)0x80;query[7]=1;
        bytes.write(query);
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeShort(0xc00c); out.writeShort(type); out.writeShort(1); out.writeInt(30);
        byte[] name=wireName(target);
        boolean service=type==64||type==65;
        out.writeShort(name.length+(service?2:0));if(service)out.writeShort(1);out.write(name);
        return bytes.toByteArray();
    }
    public static void main(String[] args) throws Exception {
        DnsRoute routing = new DnsRoute(true), legacy = new DnsRoute(false);
        check(routing.resolves(0xdf050505,53,true),"custom public DNS must not bypass domain rules");
        check(!legacy.resolves(0xdf050505,53,true),"empty rules preserve selected public resolver");
        check(!routing.resolves(0x0a424302,53,false),"home DNS is not rerouted");
        check(!routing.resolves(0xdf050505,853,true),"encrypted DNS is not advertised as covered");
        check(legacy.resolves(DnsRoute.VIRTUAL,53,false),"dedicated DNS retained without rules");
        check(!DnsRoute.broker(0xdf050505,53),"public DNS never inherits broker permission");
        check(!DnsRoute.broker(DnsRoute.VIRTUAL,443),"other ports never inherit broker permission");
        check(DnsRoute.broker(DnsRoute.VIRTUAL,53),"exact virtual broker target");
        check(routing.canReplyLocallyToDenied(DnsRoute.VIRTUAL,53),"virtual DNS local denial");
        check(!routing.canReplyLocallyToDenied(0xdf050505,53),"unknown public DNS owner gets no reply");
        check(!routing.canReplyLocallyToDenied(DnsRoute.VIRTUAL,443),"no local replies on a different port");
        check(!legacy.canReplyLocallyToDenied(DnsRoute.VIRTUAL,53),"no local denial without domain rules");
        DnsPrivacyRules rules=new DnsPrivacyRules(Set.of("blocked.example","*.sub.example"));
        check(rules.blocksQuestion(question("blocked.example")),"exact block");
        check(rules.blocksQuestion(question("BLOCKED.Example")),"case insensitive");
        check(rules.blocksQuestion(question("a.sub.example")),"subdomain block");
        check(!rules.blocksQuestion(question("sub.example")),"wildcard excludes apex");
        check(!rules.blocksQuestion(question("notblocked.example")),"not a substring");
        check(!rules.blocksQuestion(question("blocked.example.evil")),"suffix boundary");
        for(int type:new int[]{5,39,64,65}) {
            check(rules.blocksResponse(alias("blocked.example",type)),"alias target blocked "+type);
            check(!rules.blocksResponse(alias("allowed-target.example",type)),"normal alias "+type);
        }
        byte[] malformed=alias("blocked.example",5); malformed[malformed.length-1]=(byte)0xc0;
        boolean rejected=false;try{rules.blocksResponse(malformed);}catch(IOException expected){rejected=true;}
        check(rejected,"bad target refused");
        byte[] cycle=alias("allowed-target.example",5);
        int target=question("allowed.example").length+12;
        cycle=Arrays.copyOf(cycle,target+2);cycle[target-1]=2;cycle[target-2]=0;
        cycle[target]=(byte)(0xc0 | (target>>8));cycle[target+1]=(byte)target;
        rejected=false;try{rules.blocksResponse(cycle);}catch(IOException expected){rejected=true;}
        check(rejected,"compression cycle refused");
        byte[] excessive=alias("allowed-target.example",5);excessive[6]=0x7f;excessive[7]=(byte)0xff;
        rejected=false;try{rules.blocksResponse(excessive);}catch(IOException expected){rejected=true;}
        check(rejected,"record bound");
        FilterDns filter=new FilterDns(Set.of("blocked.example"));
        byte[] query=question("blocked.example");
        // android.jar methods throw if invoked: success proves this path never
        // constructs CancellationSignal or asks DnsResolver to send a request.
        byte[] reply=filter.resolve(null,query,4096);
        check((reply[2]&0x80)!=0 && (reply[3]&15)==3,"local NXDOMAIN");
        check(reply[0]==query[0]&&reply[1]==query[1],"transaction ID retained");
        check(FilterDns.questionEnd(Arrays.copyOfRange(reply,0,reply.length))<0,"response cannot become a query");
        check(reply.length==query.length && reply[5]==1 && reply[6]==0 && reply[7]==0,"question retained no answers");
        check(filter.blocked.get()==1 && filter.answers.get()==0,"separate block counter");
        check(filter.blockedQuestionReply(question("normal.example"))==null,"unattributed allowed domain never resolved");
        check(Arrays.equals(filter.blockedQuestionReply(query),reply),"unattributed listed domain gets local denial");
        rejected=false;try{filter.blockedQuestionReply(new byte[3]);}catch(IOException expected){rejected=true;}
        check(rejected,"unattributed malformed DNS dropped");
        filter.close();
        rejected=false;try{filter.resolve(null,query,4096);}catch(IOException expected){rejected=true;}
        check(rejected,"closed resolver never answers");
        System.out.println("DNS privacy packet checks passed: "+checks);
    }
}
