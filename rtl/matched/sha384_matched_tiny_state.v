`timescale 1ns/1ps
module sha384_matched_tiny_state (
 input [63:0] h0_in,h1_in,h2_in,h3_in,h4_in,h5_in,h6_in,h7_in,
 input [63:0] a_in,b_in,c_in,d_in,e_in,f_in,g_in,h_in,
 output [63:0] h0_out,h1_out,h2_out,h3_out,h4_out,h5_out,h6_out,h7_out
);
 assign h0_out=h0_in+a_in; assign h1_out=h1_in+b_in;
 assign h2_out=h2_in+c_in; assign h3_out=h3_in+d_in;
 assign h4_out=h4_in+e_in; assign h5_out=h5_in+f_in;
 assign h6_out=h6_in+g_in; assign h7_out=h7_in+h_in;
endmodule
