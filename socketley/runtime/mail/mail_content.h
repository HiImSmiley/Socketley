#pragma once
// What is inside a message from elsewhere that it is refused for: an attachment of a kind that runs (a program, a
// script, a document with macros), or what ClamAV's clamd finds when the message is streamed to it (INSTREAM).
#include <string>
#include <string_view>

#include "../../shared/net/clamd.h"

namespace socketley::mail
{

// The extensions refused unless --refuse-attachments says others: programs, scripts, shortcuts, disk images and
// Office documents that carry macros, as Gmail refuses them.
inline constexpr std::string_view default_refused_attachments =
    "ade,adp,app,bat,cab,chm,cmd,com,cpl,dll,docm,dotm,exe,hta,iso,img,jar,js,jse,lnk,msc,msi,msp,pif,potm,ppam,ppsm,"
    "pptm,ps1,psm1,reg,scr,sct,shb,sys,vb,vbe,vbs,vhd,vhdx,wsc,wsf,wsh,xlam,xlsm,xltm";

// The name of the first attachment of `msg` whose extension `list` names ("default", or "none" for none), empty for none.
std::string refused_attachment(std::string_view msg, std::string_view list);

// What clamd finds, asked as every runtime asks it (shared/net/clamd.h).
using socketley::virus_verdict;
using socketley::clamav_scan;

}   // namespace socketley::mail
