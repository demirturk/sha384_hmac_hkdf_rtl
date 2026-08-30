`timescale 1ns/1ps
module sha384_matched_tiny_sched1 (
 input [63:0] w_tm16,w_tm15,w_tm7,w_tm2,
 output [63:0] sigma0_out,sigma1_out,w_new_out
);
 wire [63:0] r1={w_tm15[0],w_tm15[63:1]};
 wire [63:0] r8={w_tm15[7:0],w_tm15[63:8]};
 wire [63:0] r19={w_tm2[18:0],w_tm2[63:19]};
 wire [63:0] r61={w_tm2[60:0],w_tm2[63:61]};
 assign sigma0_out=r1^r8^(w_tm15>>7);
 assign sigma1_out=r19^r61^(w_tm2>>6);
 assign w_new_out=w_tm16+sigma0_out+w_tm7+sigma1_out;
endmodule
