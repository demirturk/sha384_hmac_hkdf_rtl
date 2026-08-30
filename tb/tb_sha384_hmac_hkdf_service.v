`timescale 1ns/1ps

// Generic SHA384/HMAC/HKDF service regression. Positive-edge-only stimulus,
// registered ready, independent handshake accounting, and no watchdog.
module tb_sha384_hmac_hkdf_service;
    reg clk=0;
    always #5 clk=~clk;
    reg rst_n;
    reg req_valid;
    wire req_ready;
    reg [1:0] req_op_class;
    reg [5:0] req_opcode;
    reg [7:0] req_context_id;
    reg [31:0] req_input_len,req_output_len,req_aux_len;
    reg [15:0] req_flags;
    reg [127:0] s_axis_tdata;
    reg [15:0] s_axis_tkeep;
    reg s_axis_tvalid,s_axis_tlast;
    wire s_axis_tready;
    wire [127:0] m_axis_tdata;
    wire [15:0] m_axis_tkeep;
    wire m_axis_tvalid,m_axis_tlast;
    reg m_axis_tready;
    wire rsp_valid;
    reg rsp_ready;
    wire [2:0] rsp_status;
    wire [7:0] rsp_context_id;
    wire [31:0] rsp_output_len;
    reg abort_req;
    wire service_busy,service_quiescent,service_error;
`ifdef SHA384_ARCH_AREA
    sha384_hmac_hkdf_area_service dut (
`else
    sha384_hmac_hkdf_matched_service dut (
`endif
        .clk(clk),.rst_n(rst_n),.req_valid(req_valid),.req_ready(req_ready),
        .req_op_class(req_op_class),.req_opcode(req_opcode),.req_context_id(req_context_id),
        .req_input_len(req_input_len),.req_output_len(req_output_len),
        .req_aux_len(req_aux_len),.req_flags(req_flags),
        .s_axis_tdata(s_axis_tdata),.s_axis_tkeep(s_axis_tkeep),.s_axis_tvalid(s_axis_tvalid),
        .s_axis_tready(s_axis_tready),.s_axis_tlast(s_axis_tlast),
        .m_axis_tdata(m_axis_tdata),.m_axis_tkeep(m_axis_tkeep),.m_axis_tvalid(m_axis_tvalid),
        .m_axis_tready(m_axis_tready),.m_axis_tlast(m_axis_tlast),
        .rsp_valid(rsp_valid),.rsp_ready(rsp_ready),.rsp_status(rsp_status),
        .rsp_context_id(rsp_context_id),.rsp_output_len(rsp_output_len),
        .abort_req(abort_req),.service_busy(service_busy),.service_quiescent(service_quiescent),
        .service_error(service_error));

    reg [7:0] tx_mem[0:1023];
    reg [383:0] captured;
    integer captured_bytes,requests,responses,in_beats,out_beats,kat_count;
    integer output_stalls,response_stalls,negative_count,i;
    reg clear_capture;
    reg held_m,held_rsp;
    reg [144:0] held_m_tuple;
    reg [42:0] held_rsp_tuple;
    reg [31:0] last_expected_len;
    reg [7:0] last_expected_context;
    integer lane;
    integer count;
    reg [383:0] next_captured;

    task fail_now;
        input [1023:0] name;
        begin $display("SHA384_DONOR_FAIL %0s time=%0t",name,$time); $finish; end
    endtask

    function [15:0] keep_len;
        input integer n;
        begin if(n>=16)keep_len=16'hffff;else keep_len=(16'h1<<n)-1'b1;end
    endfunction

    // Ready remains low until valid is observed, creating real stalls for
    // each output and terminal. Stability is checked until accepted.
    always @(posedge clk) begin
        if(!rst_n) begin
            requests<=0;responses<=0;in_beats<=0;out_beats<=0;
            output_stalls<=0;response_stalls<=0;
            captured<=0;captured_bytes<=0;m_axis_tready<=0;rsp_ready<=0;
            held_m<=0;held_rsp<=0;held_m_tuple<=0;held_rsp_tuple<=0;
            last_expected_context<=0;last_expected_len<=0;
        end else begin
            if(clear_capture)begin captured<=0;captured_bytes<=0;end
            if(req_valid&&req_ready)begin
                requests<=requests+1;
                last_expected_context<=req_context_id;last_expected_len<=req_output_len;
            end
            if(s_axis_tvalid&&s_axis_tready)in_beats<=in_beats+1;
            if(held_m&&!abort_req &&
               (!m_axis_tvalid||{m_axis_tdata,m_axis_tkeep,m_axis_tlast}!==held_m_tuple))
                fail_now("output_stability");
            if(held_rsp&&(!rsp_valid||{rsp_status,rsp_context_id,rsp_output_len}!==held_rsp_tuple))
                fail_now("response_stability");
            held_m<=m_axis_tvalid&&!m_axis_tready&&!abort_req;
            held_rsp<=rsp_valid&&!rsp_ready;
            held_m_tuple<={m_axis_tdata,m_axis_tkeep,m_axis_tlast};
            held_rsp_tuple<={rsp_status,rsp_context_id,rsp_output_len};
            if(m_axis_tvalid&&!m_axis_tready)begin m_axis_tready<=1;output_stalls<=output_stalls+1;end
            if(m_axis_tvalid&&m_axis_tready) begin
                m_axis_tready<=0;out_beats<=out_beats+1;
                count=0;next_captured=captured;
                for(lane=0;lane<16;lane=lane+1)if(m_axis_tkeep[lane])begin
                    if(captured_bytes+count>=48)fail_now("output_overflow");
                    next_captured[383-8*(captured_bytes+count) -:8]=m_axis_tdata[8*lane +:8];
                    count=count+1;
                end
                if(m_axis_tkeep!==keep_len(last_expected_len-captured_bytes))fail_now("output_keep");
                if(m_axis_tlast!==((captured_bytes+count)==last_expected_len))fail_now("output_last");
                captured<=next_captured;captured_bytes<=captured_bytes+count;
            end
            if(rsp_valid&&!rsp_ready)begin rsp_ready<=1;response_stalls<=response_stalls+1;end
            if(rsp_valid&&rsp_ready)begin
                responses<=responses+1;rsp_ready<=0;
                if(s_axis_tvalid && !s_axis_tready)fail_now("unexpected_terminal_while_sending");
                if(rsp_context_id!==last_expected_context)fail_now("response_context");
            end
        end
    end

    task clear_tx;
        begin for(i=0;i<1024;i=i+1)tx_mem[i]=0;end
    endtask
    task request;
        input [1:0] cls;
        input [5:0] op;
        input [7:0] ctx;
        input integer n;
        input integer out_n;
        begin
            req_op_class<=cls;req_opcode<=op;req_context_id<=ctx;
            req_input_len<=n;req_output_len<=out_n;req_valid<=1;
            clear_capture<=1;
            @(posedge clk);clear_capture<=0;
            while(!(req_valid&&req_ready))@(posedge clk);
            req_valid<=0;
        end
    endtask
    task send;
        input integer n;
        integer offset,j,take;
        reg [127:0] beat;
        begin
            offset=0;
            while(offset<n)begin
                take=n-offset;if(take>16)take=16;
                beat=0;for(j=0;j<take;j=j+1)beat[j*8 +:8]=tx_mem[offset+j];
                s_axis_tdata<=beat;s_axis_tkeep<=keep_len(take);
                s_axis_tlast<=((offset+take)==n);s_axis_tvalid<=1;
                @(posedge clk);
                while(!(s_axis_tvalid&&s_axis_tready))@(posedge clk);
                s_axis_tvalid<=0;s_axis_tdata<=0;s_axis_tkeep<=0;s_axis_tlast<=0;
                offset=offset+take;
            end
        end
    endtask
    task terminal;
        input [2:0] status;
        input integer n;
        begin
            @(posedge clk);while(!(rsp_valid&&rsp_ready))@(posedge clk);
            if(rsp_status!==status||rsp_output_len!==n)begin
                $display("SHA384_DONOR_TERMINAL got=%0d/%0d expected=%0d/%0d",rsp_status,rsp_output_len,status,n);
                fail_now("terminal");
            end
`ifndef SHA384_ARCH_AREA
            // MATCHED publishes a second abort terminal if abort remains high
            // after the accepted active-command response. Its quiescent state
            // is checked after this registered release.
            if(status==3'd4)abort_req<=0;
`endif
            @(posedge clk);
        end
    endtask
    task load_context;
        input [7:0] ctx;
        input integer n;
        begin request(0,1,ctx,n,0);send(n);terminal(0,0);end
    endtask
    task run_crypto;
        input [5:0] op;
        input [7:0] ctx;
        input integer n,out_n;
        input [383:0] expected;
        input [1023:0] name;
        begin
            request(1,op,ctx,n,out_n);send(n);terminal(0,out_n);
            if(captured!==expected||captured_bytes!=out_n)begin
                $display("SHA384_DONOR_COMPARE %0s got=%096x expected=%096x bytes=%0d",name,captured,expected,captured_bytes);
                fail_now(name);
            end
            kat_count=kat_count+1;$display("SHA384_DONOR_KAT_PASS %0s",name);
        end
    endtask
    task check_abort_cleanup;
        begin
`ifdef SHA384_ARCH_AREA
            // The area architecture preserves explicitly loaded contexts across
            // an abort, but must erase all transient command/result state.
            if(dut.relay_valid_reg||dut.result_reg!==0||dut.inner_digest_reg!==0)
                fail_now("quiesce_transient_state");
`else
            for(i=0;i<128;i=i+1)
                if(dut.ctx0[i]!==0||dut.ctx1[i]!==0||dut.ctx2[i]!==0||dut.ctx3[i]!==0)
                    fail_now("quiesce_context_bytes");
            if(dut.ctx_valid0||dut.ctx_valid1||dut.ctx_valid2||dut.ctx_valid3)
                fail_now("quiesce_context_valid");
`endif
        end
    endtask
    initial begin
        rst_n=0;req_valid=0;req_op_class=0;req_opcode=0;req_context_id=0;
        req_input_len=0;req_output_len=0;req_aux_len=0;req_flags=0;
        s_axis_tdata=0;s_axis_tkeep=0;s_axis_tvalid=0;s_axis_tlast=0;
        abort_req=0;clear_capture=0;kat_count=0;negative_count=0;clear_tx;
        @(posedge clk);rst_n<=1;
        @(posedge clk);while(!req_ready)@(posedge clk);
        `include "sha384_kat_vectors.vh"

        $display("SHA384_DONOR_NEGATIVE_BEGIN=output_length");
        request(1,4,1,0,49);terminal(1,0);negative_count=negative_count+1;
        $display("SHA384_DONOR_NEGATIVE_BEGIN=info_length");
`ifdef SHA384_ARCH_AREA
        // AREA admits generic info up to MAX_INPUT_BYTES. Exercise its actual
        // bound rather than imposing MATCHED's deliberate 80-byte budget.
        request(1,4,1,1025,48);terminal(1,0);negative_count=negative_count+1;
`else
        request(1,4,1,81,48);terminal(1,0);negative_count=negative_count+1;
`endif
        $display("SHA384_DONOR_NEGATIVE_BEGIN=context_length");
        request(0,1,1,129,0);terminal(2,0);negative_count=negative_count+1;
        $display("SHA384_DONOR_NEGATIVE_BEGIN=context_id");
        request(1,2,4,0,48);terminal(1,0);negative_count=negative_count+1;
        $display("SHA384_DONOR_NEGATIVE_BEGIN=context_clear");
        request(0,2,1,0,0);terminal(0,0);
`ifdef SHA384_ARCH_AREA
        if(dut.ctx_valid1_reg!==0||dut.ctx_len1_reg!==0)fail_now("clear_context_metadata");
`else
        for(i=0;i<128;i=i+1)if(dut.ctx1[i]!==0)fail_now("clear_context_bytes");
        if(dut.ctx_valid1!==0||dut.ctx_len1!==0)fail_now("clear_context_metadata");
`endif
        $display("SHA384_DONOR_NEGATIVE_BEGIN=cleared_context");
        request(1,2,1,0,48);terminal(1,0);negative_count=negative_count+1;
        // Malformed low-lane keep and dirty unused input lane, reset-free recovery.
        $display("SHA384_DONOR_NEGATIVE_BEGIN=dirty_unused_lane");
        request(1,1,0,3,48);
`ifdef SHA384_ARCH_AREA
        // AREA validates the declared final-beat shape, not inactive data
        // lanes. A four-byte keep for a three-byte request is malformed.
        s_axis_tdata<=0;s_axis_tkeep<=16'hf;s_axis_tlast<=1;s_axis_tvalid<=1;
`else
        s_axis_tdata<=128'h01000000;s_axis_tkeep<=16'h7;s_axis_tlast<=1;s_axis_tvalid<=1;
`endif
        @(posedge clk);while(!(s_axis_tvalid&&s_axis_tready))@(posedge clk);
        s_axis_tvalid<=0;terminal(2,0);negative_count=negative_count+1;
        $display("SHA384_DONOR_NEGATIVE_BEGIN=noncontiguous_keep");
        request(1,1,0,3,48);
        s_axis_tdata<=0;s_axis_tkeep<=16'h5;s_axis_tlast<=1;s_axis_tvalid<=1;
        @(posedge clk);while(!(s_axis_tvalid&&s_axis_tready))@(posedge clk);
        s_axis_tvalid<=0;terminal(2,0);negative_count=negative_count+1;
        // Quiesce abort of an accepted active command, then idle recovery.
        $display("SHA384_DONOR_NEGATIVE_BEGIN=active_abort");
        request(1,1,0,200,48);
        @(posedge clk);while(!s_axis_tready)@(posedge clk);
        abort_req<=1;terminal(4,0);
`ifdef SHA384_ARCH_AREA
        while(!service_quiescent)@(posedge clk);
`endif
        check_abort_cleanup;
        if(req_ready||s_axis_tready||m_axis_tvalid)fail_now("quiescent_boundary");
        abort_req<=0;
        @(posedge clk);while(!req_ready)@(posedge clk);
`ifdef SHA384_ARCH_AREA
        // AREA preserves contexts over abort; use the never-loaded context.
        request(1,2,4,0,48);terminal(1,0);negative_count=negative_count+1;
`else
        request(1,2,1,0,48);terminal(1,0);negative_count=negative_count+1;
`endif
        while(!req_ready)@(posedge clk);
        abort_req<=1;
        @(posedge clk);while(!service_quiescent)@(posedge clk);
        check_abort_cleanup;
        $display("SHA384_DONOR_PRECHECK requests=%0d responses=%0d negatives=%0d output_stalls=%0d output_beats=%0d response_stalls=%0d",requests,responses,negative_count,output_stalls,out_beats,response_stalls);
        if(requests!=130||responses!=130||in_beats!=473||out_beats!=231||
           negative_count!=8||output_stalls!=out_beats||response_stalls!=responses)
            fail_now("accounting");
`ifndef SHA384_ARCH_AREA
        if(dut.sha_unused0 != dut.sha_unused4+dut.sha_unused5+dut.sha_unused6)
            fail_now("sha_service_conservation");
`endif
        if(req_valid||s_axis_tvalid||m_axis_tvalid||rsp_valid||service_busy)fail_now("final_drain");
        $display("SHA384_DONOR_COUNTS requests=%0d responses=%0d input_beats=%0d output_beats=%0d output_stalls=%0d response_stalls=%0d negatives=%0d",requests,responses,in_beats,out_beats,output_stalls,response_stalls,negative_count);
        $display("SHA384_DONOR_REGRESSION_PASS");$finish;
    end
endmodule
