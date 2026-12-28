//! AVT, the Autonomous Vigilance Terminal, ported from Python. Each module matches one or more `avt_*.py` files.
mod analyze;
mod app;
mod auth;
mod backup;
mod cloud;
mod connect;
mod core;
mod db;
mod difflib;
mod eml;
mod evidence;
mod evolve;
mod fetch;
mod geo;
mod honey;
mod http;
mod hub;
mod integrity;
mod ipaddr;
mod live;
mod mail;
mod maya;
mod migrate;
mod net;
mod nextgen;
mod nx52;
mod nx53;
mod nx54;
mod nx5;
mod obs;
mod oncall;
mod ops;
mod os;
mod origin;
mod pdf;
mod plus;
mod py;
mod sec;
mod selfscan;
mod team;
mod training;
mod triage;
mod twin;
mod uconn;
mod ui;
mod vault;
mod voice;
mod winpack;
mod xm;

fn main() {
    app::main()
}
