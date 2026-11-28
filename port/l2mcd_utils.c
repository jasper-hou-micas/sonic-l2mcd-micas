/*
 * Copyright 2019 Broadcom.  The term “Broadcom” refers to Broadcom Inc. and/or
 * its subsidiaries.

 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "l2mcd.h"
#include "l2mcd_mcast_co.h"
#include "l2mcd_mld_port.h"
#include "l2mcd_portdb.h"
#include <linux/if_bridge.h>

extern struct list *snooping_enabled_vlans[MCAST_AFI_MAX];
struct list *pending_interface;

void l2mcd_port_state_notify_handler(l2mcd_if_tree_t *l2mcd_if_tree,int state_up)
{
    VRF_INDEX vrf_index = L2MCD_DEFAULT_VRF_IDX;
	mld_vlan_node_t *vlan_node = NULL;
	struct listnode *node = NULL;
	int afi = L2MCD_IPV4_AFI;
    int port = l2mcd_if_tree->ifid;
	MCGRP_CLASS *mcgrp = NULL;

    L2MCD_LOG_DEBUG("%s(%d)port %d %s state %d", FN, LN, port, mld_get_if_name_from_port(port), state_up);
    for (afi = L2MCD_IPV4_AFI; afi <= MCAST_AFI_MAX; afi++)
    {
        mcgrp = MCGRP_GET_INSTANCE_FROM_VRFINDEX(afi, vrf_index);
        LIST_LOOP(snooping_enabled_vlans[afi - 1], vlan_node, node)
        {
            if (is_mld_vlan_snooping_enabled(vlan_node, afi))
            {
                if (mld_is_port_member_of_vlan(vlan_node, port))
                {
                    L2MCD_VLAN_LOG_INFO(vlan_node->ivid, "%s:%d:[vlan:%d] port: %s[%d] state_up:%d ivid %d snp_enbl %d mbr_vlan %d",
                                        FN, LN, vlan_node->ivid, l2mcd_if_tree->iname, port, state_up, vlan_node->ivid,
                                        is_mld_vlan_snooping_enabled(vlan_node, afi),
                                        mld_is_port_member_of_vlan(vlan_node, port));
                    mld_protocol_port_state_notify(vlan_node, afi, mcgrp, port, state_up);
                }
            }
        }
    }
    return;
}

/*
 * IF Tree  
 */
int l2mcd_add_kif_to_if(char *ifname, uint32_t ifid, int fd, struct event *ev, int po_id, int vid, int op_code, int oper, int proto)
{
    uint32_t kif;
    kif = if_nametoindex(ifname);
    l2mcd_if_tree_t *l2mcd_if_tree1, *l2mcd_if_tree2;
    int new_entry=0;

    l2mcd_if_tree1 = l2mcd_kif_to_if(kif);
    if (!l2mcd_if_tree1)
    {
        l2mcd_if_tree1 = (l2mcd_if_tree_t *)calloc(1, (sizeof(l2mcd_if_tree_t)));
        if (!l2mcd_if_tree1) return -1;
        l2mcd_if_tree2 = (l2mcd_if_tree_t *)calloc(1, (sizeof(l2mcd_if_tree_t)));
        if (!l2mcd_if_tree2) 
        { 
            free(l2mcd_if_tree1); 
            return -1;
        }
        M_AVLL_INIT_NODE(l2mcd_if_tree1->node);
        M_AVLL_INIT_NODE(l2mcd_if_tree2->node);
        new_entry=1;
    }
    else
    {
         l2mcd_if_tree2 = l2mcd_if_to_kif(ifid);
         if (!l2mcd_if_tree2) 
         {
            L2MCD_INIT_LOG("Err kif_to_if: if:%d  get found. if_to_kif exists  \n",ifid);
            return -1;
         } 
    }
    
    l2mcd_if_tree1->kif = l2mcd_if_tree2->kif = kif;
    if (oper != -1)
    {
        l2mcd_if_tree1->link = l2mcd_if_tree2->link = oper;
    }
    if (po_id != -1)
    {
        l2mcd_if_tree1->po_id = l2mcd_if_tree2->po_id = po_id;
    }
    if (oper != -1 || po_id != -1)
    {
        /* link and spanning tree: what the port list says is its link, not
         * whether it forwards (L2MCD_STP_STATE) */
        l2mcd_if_tree1->oper = l2mcd_if_tree2->oper = l2mcd_if_forwarding(l2mcd_if_tree1);
    }

    if (fd != -1 && ev) {
        if (proto == L2MCD_PROTO_IGMP) {
            l2mcd_if_tree1->igmp_sock_fd = l2mcd_if_tree2->igmp_sock_fd = fd;
            l2mcd_if_tree1->igmp_rx_event = l2mcd_if_tree2->igmp_rx_event = ev;
        } else if (proto == L2MCD_PROTO_MLD) {
            l2mcd_if_tree1->mld_sock_fd = l2mcd_if_tree2->mld_sock_fd = fd;
            l2mcd_if_tree1->mld_rx_event = l2mcd_if_tree2->mld_rx_event = ev;
        } else {
            return -1;
        }
    }

    if (vid != -1)
    {
        if (op_code) 
        {
            L2MCD_VLAN_BM_SET(l2mcd_if_tree2->bm, vid);
            L2MCD_VLAN_BM_SET(l2mcd_if_tree1->bm, vid);
            L2MCD_LOG_DEBUG("set vid idx:%d pos:%d",vid, L2MCD_VLAN_BM_IDX(vid), L2MCD_VLAN_BM_POS(vid));
        }
        else
        {
            L2MCD_VLAN_BM_CLR(l2mcd_if_tree2->bm,vid);
            L2MCD_VLAN_BM_CLR(l2mcd_if_tree1->bm, vid);
            L2MCD_LOG_DEBUG("clear vid idx:%d pos:%d",vid, L2MCD_VLAN_BM_IDX(vid), L2MCD_VLAN_BM_POS(vid));
        } 
    }

    if (new_entry)
    {
        l2mcd_if_tree1->ifid = l2mcd_if_tree2->ifid = ifid;
        memcpy(l2mcd_if_tree1->iname, ifname, L2MCD_IFNAME_SIZE);
        memcpy(l2mcd_if_tree2->iname, ifname,L2MCD_IFNAME_SIZE);
        if (!M_AVLL_INSERT(g_l2mcd_kif_to_if_tree, l2mcd_if_tree1))
        {
            L2MCD_INIT_LOG("%s AVL Insert Error: if_to_kif: kif:%d if:%d iname:%s sk:%d", __FUNCTION__, l2mcd_if_tree1->ifid,l2mcd_if_tree1->kif, l2mcd_if_tree1->iname, l2mcd_if_tree1->sock_fd);
        }
        if (!M_AVLL_INSERT(g_l2mcd_if_to_kif_tree, l2mcd_if_tree2))
        {
            L2MCD_INIT_LOG("%s AVL Insert Error: if_to_kif: kif:%d if:%d iname:%s sk:%d", __FUNCTION__, l2mcd_if_tree2->kif,l2mcd_if_tree2->ifid, l2mcd_if_tree2->iname, l2mcd_if_tree2->sock_fd); 
        }

        L2MCD_INIT_LOG("%s kif_to_if: kif:%d if:%d iname:%s sk:%d ev:%p",
                       __FUNCTION__, l2mcd_if_tree1->ifid, l2mcd_if_tree1->kif, l2mcd_if_tree1->iname, l2mcd_if_tree1->sock_fd, ev);
        L2MCD_INIT_LOG("%s if_to_kif: if:%d kif:%d iname:%s sk:%d ev:%p",
                       __FUNCTION__, l2mcd_if_tree2->kif, l2mcd_if_tree2->ifid, l2mcd_if_tree2->iname, l2mcd_if_tree2->sock_fd, ev);
    }
    return 0;
}

l2mcd_if_tree_t* l2mcd_kif_to_if(uint32_t kif)
{
    return(M_AVLL_FIND(g_l2mcd_kif_to_if_tree, &kif));
}

l2mcd_if_tree_t* l2mcd_if_to_kif(uint32_t ifid)
{
    return(M_AVLL_FIND(g_l2mcd_if_to_kif_tree, &ifid));
}

l2mcd_if_tree_t* l2mcd_kif_to_rx_if(uint32_t kif)
{
    l2mcd_if_tree_t *l2mcd_if_tree;
    l2mcd_if_tree = l2mcd_kif_to_if(kif);
    if (!l2mcd_if_tree) return NULL;
    if (l2mcd_if_tree->po_id)
    {
        return (l2mcd_if_to_kif(l2mcd_if_tree->po_id));
    
    }
    return l2mcd_if_tree;
}

static void l2mcd_port_oper_set(l2mcd_if_tree_t *t1, l2mcd_if_tree_t *t2, int oper, int notify, const char *why)
{
    t1->oper = t2->oper = oper;
    if (!notify)
        return;
    l2mcd_port_state_notify_handler(t2, oper);
    if (!strcmp(why, "(link change)"))
        return;     /* l2mcd_portstate_update() logs the link */
    L2MCD_LOG_NOTICE("%s port:%s kif:%d link:%s stp:%s: %s %s", FN, t2->iname, t2->kif,
                     t2->link ? "up" : "down",
                     t2->po_id ? "(LAG member)" : l2mcd_brport_state_name(l2mcd_brport_state(t2->kif)),
                     oper ? "snooping on" : "snooping off", why);
}

int l2mcd_portstate_update(int kif, int state, char *iname)
{
    l2mcd_if_tree_t *l2mcd_if_tree1 = NULL;
    l2mcd_if_tree_t *l2mcd_if_tree2 = NULL;
    int prev_oper, prev_link, oper;
    int recreated = FALSE;

    l2mcd_if_tree1 = l2mcd_kif_to_if(kif);
    if (l2mcd_if_tree1)
        l2mcd_if_tree2 = l2mcd_if_to_kif(l2mcd_if_tree1->ifid);

    if (!l2mcd_if_tree1 || !l2mcd_if_tree2)
    {
        L2MCD_LOG_NOTICE(
            "%s Port:%s kif:%d state:%d if_tree not found, recreate",
            __FUNCTION__, iname, kif, state);

        /*
         * A corresponding IGMP/MLD port tree is created based on the iname.
         */
        if (l2mcd_port_list_update(iname, state, TRUE) != 0)
        {
            L2MCD_LOG_NOTICE(
                "%s Port:%s kif:%d recreate port tree failed",
                __FUNCTION__, iname, kif);
            return -1;
        }

        l2mcd_if_tree1 = l2mcd_kif_to_if(kif);
        if (l2mcd_if_tree1)
            l2mcd_if_tree2 = l2mcd_if_to_kif(l2mcd_if_tree1->ifid);

        if (!l2mcd_if_tree1 || !l2mcd_if_tree2)
        {
            L2MCD_LOG_NOTICE(
                "%s Port:%s kif:%d recreate succeeded but tree still missing",
                __FUNCTION__, iname, kif);
            return -1;
        }

        /*
         * The port tree has just been rebuilt and needs to be forcibly synchronized once.
         */
        recreated = TRUE;
    }
    prev_oper = l2mcd_if_tree1->oper;
    prev_link = l2mcd_if_tree1->link;

    l2mcd_if_tree1->link = l2mcd_if_tree2->link = state;
    oper = l2mcd_if_forwarding(l2mcd_if_tree1);

    /*
     * The protocol hears of the port's state (link and spanning tree,
     * L2MCD_STP_STATE) only when it actually changes, or when the port tree
     * has just been rebuilt; the link status notification only when the link
     * changes.
     */
    l2mcd_port_oper_set(l2mcd_if_tree1, l2mcd_if_tree2, oper, recreated || prev_oper != oper,
                        state != prev_link ? "(link change)" : "(spanning tree)");
    if (recreated || prev_link != state)
    {
        l2mcsyncd_send_notify(
            NOTIFY_PARAM_LINK_STATUS,
            state ? "up" : "down",
            l2mcd_if_tree2->iname);

        L2MCD_LOG_NOTICE(
            "%s kif:%d port:%s state:%s changed",
            __FUNCTION__, kif, l2mcd_if_tree2->iname,
            state ? "UP" : "DOWN");
    }

    return 0;
}
int l2mcd_port_list_update(char *pnames, int oper_state, int is_add)
{
    int ifidx, kif, rc = 0;
    l2mcd_if_tree_t *if_tree = NULL;
    struct event *igmp_rx_event = NULL;
    struct event *mld_rx_event = NULL;
    int sock_fd, mld_sock_fd;

    ifidx = portdb_get_portindex_from_ifname(pnames);

    if ((ifidx <= 0) || (ifidx == NO_SUCH_PORT)) {
        kif = if_nametoindex(pnames);
        if (strstr(pnames, "PortChannel")) {
            ifidx = L2MCD_PORTDB_LAGIF_START_IDX + kif;
        } else {
            ifidx = L2MCD_PORTDB_PHYIF_START_IDX + kif;
        }
        rc = portdb_add_ifname(pnames, strlen(pnames)+1, ifidx);
        L2MCD_LOG_NOTICE("%s portdb add port:%s, index:%d rc:%d", __FUNCTION__, pnames, ifidx, rc);
    }

    if_tree = l2mcd_if_to_kif(ifidx);
    kif = if_nametoindex(pnames);
    L2MCD_INIT_LOG("%s PortInfo RX: %s, ifidx:%d oper:%d is_add:%d is_lag:%d, kif:%d", 
                   __FUNCTION__, pnames, ifidx, oper_state, is_add,
                   L2MCD_IFINDEX_IS_LAG(ifidx), kif);

    if (L2MCD_IFINDEX_IS_LAG(ifidx)) {
        L2MCD_INIT_LOG("LAG ifidx:%d %s", ifidx, pnames);
        if (!is_add) {
            if (if_tree) l2mcd_del_if_tree(ifidx);
            return 0;
        }
        l2mcd_add_kif_to_if(pnames, ifidx, -1, NULL, -1, -1, -1, oper_state, L2MCD_PROTO_IGMP);
        l2mcd_add_kif_to_if(pnames, ifidx, -1, NULL, -1, -1, -1, oper_state, L2MCD_PROTO_MLD);//mld
        return 0;
    }

    if (!is_add) {
        if (if_tree) {
            if (if_tree->igmp_sock_fd)
                l2mcd_igmprx_sock_close(pnames, if_tree->igmp_sock_fd, if_tree->igmp_rx_event);
            if (if_tree->mld_sock_fd)
                l2mcd_mldrx_sock_close(pnames, if_tree->mld_sock_fd, if_tree->mld_rx_event);

            l2mcd_del_if_tree(ifidx);
            rc = portdb_delete_ifname(pnames);
            L2MCD_LOG_NOTICE("%s portdb delete port:%s, index:%d rc:%d", __FUNCTION__, pnames, ifidx, rc);
        }
        return 0;
    }

    if (kif <= 0) {
        L2MCD_INIT_LOG("%s PortInfo RX: %s, if:%d is_add:%d oper_state:%d not available",
                        __FUNCTION__, pnames, kif, is_add, oper_state);
        return -1;
    }

    // breakout
    if (if_tree && if_tree->kif != kif) {
        if (if_tree->igmp_sock_fd)
            l2mcd_igmprx_sock_close(pnames, if_tree->igmp_sock_fd, if_tree->igmp_rx_event);
        if (if_tree->mld_sock_fd)
            l2mcd_mldrx_sock_close(pnames, if_tree->mld_sock_fd, if_tree->mld_rx_event);

        l2mcd_del_if_tree(ifidx);
        rc = portdb_delete_ifname(pnames);
        L2MCD_LOG_NOTICE("%s portdb delete2 port:%s, index:%d rc:%d", __FUNCTION__, pnames, ifidx, rc);
        if_tree = NULL;
    }

    if (if_tree && if_tree->sock_fd)
    {
        L2MCD_INIT_LOG("IGMP socket already exists for %s, if:%d, fd:%d", pnames, kif, if_tree->mld_sock_fd);
    }
    else
    {
        igmp_rx_event = l2mcd_igmprx_sock_init(&sock_fd, pnames);
        if (igmp_rx_event)
        {
            rc = l2mcd_add_kif_to_if(pnames, ifidx, sock_fd, igmp_rx_event, -1, -1, -1, oper_state, L2MCD_PROTO_IGMP);
        }
        else
        {
            L2MCD_INIT_LOG("IGMP socket create failed for RX %s, if:%d", pnames, kif);
        }
    }

    if (if_tree && if_tree->mld_sock_fd)
    {
        L2MCD_INIT_LOG("MLD socket already exists for %s, if:%d, fd:%d", pnames, kif, if_tree->mld_sock_fd);
    }
    else
    {
        // Initialize MLD RX socket
        mld_rx_event = l2mcd_mldrx_sock_init(&mld_sock_fd, pnames);

        if (mld_rx_event)
        {
            // Create tree node (if needed) and bind socket
            rc = l2mcd_add_kif_to_if(pnames, ifidx, mld_sock_fd, mld_rx_event, -1, -1, -1, oper_state, L2MCD_PROTO_MLD);
        }
        else
        {
            L2MCD_INIT_LOG("MLD socket create failed for %s, if:%d", pnames, kif);
        }
    }

    return rc;
}

int l2mcd_del_if_tree(uint32_t ifid)
{
    l2mcd_if_tree_t *l2mcd_if_tree = M_AVLL_FIND(g_l2mcd_if_to_kif_tree, &ifid);
    l2mcd_if_tree_t *l2mcd_if_tree2;
    uint32_t kif;
    if (l2mcd_if_tree)
    {
        kif = l2mcd_if_tree->kif;
        l2mcd_if_tree2 = M_AVLL_FIND(g_l2mcd_kif_to_if_tree, &kif);
        M_AVLL_DELETE(g_l2mcd_if_to_kif_tree, l2mcd_if_tree);
        free(l2mcd_if_tree);
        if (l2mcd_if_tree2)
        {
            M_AVLL_DELETE(g_l2mcd_kif_to_if_tree, l2mcd_if_tree2);
            free(l2mcd_if_tree2);
        }
    }
    return 0;
}

//GNU AVL comparison
int l2mcd_avl_compare_u32(const void *ptr1, const void *ptr2, void *params)
{
    int offset = *(int *) params;
    uint32_t key1 = *(uint32_t *) (ptr1);
    uint32_t key2 = *(uint32_t *) (ptr2);
    L2MCD_LOG_DEBUG("%s keys (%d,%d) offset:%d ptrs(%p,%p)",__FUNCTION__, key1, key2, offset, ptr1, ptr2);
    if (key1 > key2)
    {
        return 1;
    }
    else if(key1 < key2)
    {
        return -1;
    }
    return 0;
}

int l2mcd_avl_compare_addr6(const void *ptr1, const void *ptr2, void *params)
{
    int offset = *(int *)params;
    IPV6_ADDRESS *key1 = (IPV6_ADDRESS *)ptr1;
    IPV6_ADDRESS *key2 = (IPV6_ADDRESS *)ptr2;

    int cmp = memcmp(key1, key2, sizeof(IPV6_ADDRESS));

    L2MCD_LOG_DEBUG("%s offset:%d ptrs(%p,%p) cmp_result:%d", __FUNCTION__, offset, ptr1, ptr2, cmp);

    if (cmp > 0)
    {
        return 1;
    }
    else if (cmp < 0)
    {
        return -1;
    }
    return 0;
}

int l2mcd_avll_init()
{
    static int offset_kif=M_AVLL_OFFSETOF(l2mcd_if_tree_t, kif);
    static int offset_ifid=M_AVLL_OFFSETOF(l2mcd_if_tree_t, ifid);
    static int offset=M_AVLL_OFFSETOF(portdb_entry_t, port_index);
    g_l2mcd_kif_to_if_tree= L2MCD_AVL_CREATE(l2mcd_avl_compare_u32, (void *) &offset_kif, NULL);
    g_l2mcd_if_to_kif_tree= L2MCD_AVL_CREATE(l2mcd_avl_compare_u32, (void *) &offset_ifid, NULL);
    gMld.portdb_tree = L2MCD_AVL_CREATE(l2mcd_avl_compare_u32, (void *) &offset, NULL);
    gMld.ve_portdb_tree = L2MCD_AVL_CREATE(l2mcd_avl_compare_u32, (void *) &offset, NULL);
    L2MCD_INIT_LOG_INFO("%s kif_to_if_tree:%p keyoset:%d , if_to_kif_tree:%p, keyoset:%d",
          __FUNCTION__, g_l2mcd_kif_to_if_tree, offset_kif,g_l2mcd_if_to_kif_tree, offset_ifid);
    pending_interface = list_new();
    return 0;
}

/* ---- spanning tree (L2MCD_STP_STATE, l2mcd.h) ---- */

/* The kernel bridge port state of each netdev, by ifindex: BR_STATE_* from
 * the AF_BRIDGE link messages, L2MCD_BRSTATE_UNKNOWN for a netdev that is no
 * bridge port or whose state has not been seen. */
static int8_t *g_brstate;
static uint32_t g_brstate_n;
#define L2MCD_BRSTATE_MAX_KIF (1u << 20)

int l2mcd_brport_state(uint32_t kif)
{
    return kif < g_brstate_n ? g_brstate[kif] : L2MCD_BRSTATE_UNKNOWN;
}

const char *l2mcd_brport_state_name(int state)
{
    switch (state) {
    case BR_STATE_DISABLED:   return "disabled";
    case BR_STATE_LISTENING:  return "listening";
    case BR_STATE_LEARNING:   return "learning";
    case BR_STATE_FORWARDING: return "forwarding";
    case BR_STATE_BLOCKING:   return "blocking";
    default:                  return "unknown";
    }
}

void l2mcd_brport_set(uint32_t kif, int state)
{
    if (kif >= g_brstate_n) {
        uint32_t n = g_brstate_n ? g_brstate_n : 256;
        int8_t *t;

        if (state == L2MCD_BRSTATE_UNKNOWN)
            return;
        if (kif >= L2MCD_BRSTATE_MAX_KIF) {
            L2MCD_LOG_NOTICE("%s kif %u: no state kept for an ifindex this high (not forwarding)", FN, kif);
            return;
        }
        while (n <= kif)
            n *= 2;
        t = realloc(g_brstate, n);
        if (!t) {
            L2MCD_LOG_ERR("%s kif %u: no memory for its state (not forwarding)", FN, kif);
            return;
        }
        memset(t + g_brstate_n, L2MCD_BRSTATE_UNKNOWN, n - g_brstate_n);
        g_brstate = t;
        g_brstate_n = n;
    }
    g_brstate[kif] = (int8_t)state;
}

void l2mcd_brport_clear_all(void)
{
    if (g_brstate)
        memset(g_brstate, L2MCD_BRSTATE_UNKNOWN, g_brstate_n);
}

/* Whether the port takes part in snooping: its link is up and, unless it is a
 * LAG member (whose frames are the LAG's, l2mcd_kif_to_rx_if), its bridge
 * port is forwarding. Learning is not forwarding: the chip learns and drops. */
int l2mcd_if_forwarding(l2mcd_if_tree_t *t)
{
    if (!t || !t->link)
        return FALSE;
    if (t->po_id)
        return TRUE;
    return l2mcd_brport_state(t->kif) == BR_STATE_FORWARDING;
}

/* The port's bridge state changed (or may have): tell the protocol if that
 * changes whether it takes part, as l2mcd_portstate_update() does for a link. */
void l2mcd_port_reevaluate(uint32_t kif, const char *why)
{
    l2mcd_if_tree_t *t1 = l2mcd_kif_to_if(kif), *t2;
    int oper;

    if (!t1 || !(t2 = l2mcd_if_to_kif(t1->ifid)))
        return;
    oper = l2mcd_if_forwarding(t1);
    if (oper != t1->oper)
        l2mcd_port_oper_set(t1, t2, oper, TRUE, why);
}

void l2mcd_port_reevaluate_all(const char *why)
{
    l2mcd_if_tree_t *t, *next;

    for (t = M_AVLL_FIRST(g_l2mcd_kif_to_if_tree); t; t = next) {
        next = M_AVLL_NEXT(g_l2mcd_kif_to_if_tree, t->node);
        l2mcd_port_reevaluate(t->kif, why);
    }
}

/* A frame arrived on port t (the LAG for a member): dropped, before anything
 * reads it, unless the port takes part in snooping. Counted (l2mcd_ctl's
 * not-fwd); the log line is at INFO: a blocking port hears a querier for as
 * long as it blocks. */
int l2mcd_rx_port_ok(int afi, uint32_t vid, l2mcd_if_tree_t *t)
{
    if (t->oper)
        return TRUE;
    g_rx_stats_not_fwd++;
    L2MCD_LOG_INFO("%s rx: dropped on Vlan%u port %s: not forwarding (link %s, spanning tree %s)",
                   afi == L2MCD_IPV6_AFI ? "MLD" : "IGMP", vid, t->iname, t->link ? "up" : "down",
                   t->po_id ? "LAG member" : l2mcd_brport_state_name(l2mcd_brport_state(t->kif)));
    return FALSE;
}

/* Nothing is sent out of a port that does not take part in snooping. */
int l2mcd_tx_port_ok(l2mcd_if_tree_t *t, uint32_t vid)
{
    if (t->oper)
        return TRUE;
    g_tx_stats_not_fwd++;
    L2MCD_LOG_DEBUG("tx: not sent on Vlan%u port %s: not forwarding", vid, t->iname);
    return FALSE;
}
