`timescale 1ns/1ps
module sha384_matched_tiny_round1 (
 input [63:0] a_in,b_in,c_in,d_in,e_in,f_in,g_in,h_in,w_in,k_in,
 output [63:0] a_out,b_out,c_out,d_out,e_out,f_out,g_out,h_out,
 output [63:0] temp1_out,temp2_out
);
 wire [63:0] ch_w,maj_w,bs0_w,bs1_w,temp1_w,temp2_w;
 wire [63:0] a_ror28_w={a_in[27:0],a_in[63:28]};
 wire [63:0] a_ror34_w={a_in[33:0],a_in[63:34]};
 wire [63:0] a_ror39_w={a_in[38:0],a_in[63:39]};
 wire [63:0] e_ror14_w={e_in[13:0],e_in[63:14]};
 wire [63:0] e_ror18_w={e_in[17:0],e_in[63:18]};
 wire [63:0] e_ror41_w={e_in[40:0],e_in[63:41]};
 assign ch_w=(e_in&f_in)^((~e_in)&g_in);
 assign maj_w=(a_in&b_in)^(a_in&c_in)^(b_in&c_in);
 assign bs0_w=a_ror28_w^a_ror34_w^a_ror39_w;
 assign bs1_w=e_ror14_w^e_ror18_w^e_ror41_w;
 assign temp1_w=h_in+bs1_w+ch_w+k_in+w_in;
 assign temp2_w=bs0_w+maj_w;
 assign a_out=temp1_w+temp2_w; assign b_out=a_in; assign c_out=b_in; assign d_out=c_in;
 assign e_out=d_in+temp1_w; assign f_out=e_in; assign g_out=f_in; assign h_out=g_in;
 assign temp1_out=temp1_w; assign temp2_out=temp2_w;
endmodule
