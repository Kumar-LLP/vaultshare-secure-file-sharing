"""Team & directory endpoints with strict Manager team-scoping."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_client_ip, get_current_auth, require_roles
from app.db.session import get_db
from app.models import Team, TeamMember, TeamMemberRole, User, UserRole
from app.schemas.auth import MessageResponse
from app.services.audit import record_audit
from app.services.rbac import is_team_manager

router = APIRouter(prefix="/api/v1", tags=["Teams"])


class TeamCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=500)


class TeamMemberAddRequest(BaseModel):
    user_id: uuid.UUID
    member_role: TeamMemberRole = TeamMemberRole.MEMBER


@router.get("/users/directory")
async def user_directory(
    q: str = "",
    auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.MANAGER, UserRole.USER, UserRole.VIEWER)
    ),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(User).where(User.is_active.is_(True)).order_by(User.email.asc()).limit(50)
    if q.strip():
        like = f"%{q.strip().lower()}%"
        stmt = (
            select(User)
            .where(
                User.is_active.is_(True),
                (User.email.ilike(like) | User.full_name.ilike(like)),
            )
            .order_by(User.email.asc())
            .limit(25)
        )
    users = (await db.execute(stmt)).scalars().all()
    return [
        {"id": str(u.id), "email": u.email, "full_name": u.full_name, "role": u.role.value}
        for u in users
    ]


@router.get("/teams")
async def list_teams(
    auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.MANAGER, UserRole.USER, UserRole.VIEWER)
    ),
    db: AsyncSession = Depends(get_db),
):
    if auth.user.role == UserRole.ADMIN:
        teams = (await db.execute(select(Team).order_by(Team.name.asc()))).scalars().all()
        return [
            {
                "id": str(t.id),
                "name": t.name,
                "description": t.description,
                "my_role": "admin",
                "created_at": t.created_at.isoformat(),
            }
            for t in teams
        ]

    rows = (
        await db.execute(
            select(Team, TeamMember.member_role)
            .join(TeamMember, TeamMember.team_id == Team.id)
            .where(TeamMember.user_id == auth.user.id)
            .order_by(Team.name.asc())
        )
    ).all()
    return [
        {
            "id": str(t.id),
            "name": t.name,
            "description": t.description,
            "my_role": mr.value,
            "created_at": t.created_at.isoformat(),
        }
        for t, mr in rows
    ]


@router.post("/teams", status_code=status.HTTP_201_CREATED)
async def create_team(
    payload: TeamCreateRequest,
    request: Request,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.MANAGER)),
    db: AsyncSession = Depends(get_db),
):
    existing = (
        await db.execute(select(Team).where(Team.name == payload.name.strip()))
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Team name already exists.")

    team = Team(
        id=uuid.uuid4(),
        name=payload.name.strip(),
        description=(payload.description.strip() if payload.description else None),
        created_by=auth.user.id,
    )
    db.add(team)
    await db.flush()
    db.add(
        TeamMember(
            id=uuid.uuid4(),
            team_id=team.id,
            user_id=auth.user.id,
            member_role=TeamMemberRole.MANAGER,
        )
    )
    await record_audit(
        db,
        action="team.created",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="team",
        resource_id=str(team.id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
        details={"name": team.name},
    )
    await db.commit()
    return {"id": str(team.id), "name": team.name, "description": team.description}


@router.get("/teams/{team_id}/members")
async def list_team_members(
    team_id: uuid.UUID,
    auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.MANAGER, UserRole.USER, UserRole.VIEWER)
    ),
    db: AsyncSession = Depends(get_db),
):
    team = (await db.execute(select(Team).where(Team.id == team_id))).scalar_one_or_none()
    if team is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team not found.")

    if auth.user.role != UserRole.ADMIN:
        mem = (
            await db.execute(
                select(TeamMember).where(
                    TeamMember.team_id == team_id, TeamMember.user_id == auth.user.id
                )
            )
        ).scalar_one_or_none()
        if mem is None:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not a member of this team.")

    rows = (
        await db.execute(
            select(TeamMember, User)
            .join(User, User.id == TeamMember.user_id)
            .where(TeamMember.team_id == team_id)
            .order_by(User.email.asc())
        )
    ).all()
    return [
        {
            "user_id": str(u.id),
            "email": u.email,
            "full_name": u.full_name,
            "user_role": u.role.value,
            "member_role": tm.member_role.value,
        }
        for tm, u in rows
    ]


@router.post("/teams/{team_id}/members", status_code=status.HTTP_201_CREATED)
async def add_team_member(
    team_id: uuid.UUID,
    payload: TeamMemberAddRequest,
    request: Request,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.MANAGER)),
    db: AsyncSession = Depends(get_db),
):
    if not await is_team_manager(db, auth.user, team_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only manage members of your own team.",
        )

    target_user = (
        await db.execute(select(User).where(User.id == payload.user_id, User.is_active.is_(True)))
    ).scalar_one_or_none()
    if target_user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    existing = (
        await db.execute(
            select(TeamMember).where(
                TeamMember.team_id == team_id, TeamMember.user_id == payload.user_id
            )
        )
    ).scalar_one_or_none()
    if existing:
        existing.member_role = payload.member_role
    else:
        db.add(
            TeamMember(
                id=uuid.uuid4(),
                team_id=team_id,
                user_id=payload.user_id,
                member_role=payload.member_role,
            )
        )

    await record_audit(
        db,
        action="team.member_added",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="team",
        resource_id=str(team_id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
        details={"member_id": str(payload.user_id), "member_role": payload.member_role.value},
    )
    await db.commit()
    return MessageResponse(message="Team member saved.")


@router.delete("/teams/{team_id}/members/{user_id}", response_model=MessageResponse)
async def remove_team_member(
    team_id: uuid.UUID,
    user_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.MANAGER)),
    db: AsyncSession = Depends(get_db),
):
    if not await is_team_manager(db, auth.user, team_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only manage members of your own team.",
        )

    mem = (
        await db.execute(
            select(TeamMember).where(TeamMember.team_id == team_id, TeamMember.user_id == user_id)
        )
    ).scalar_one_or_none()
    if mem is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found.")

    await db.delete(mem)
    await record_audit(
        db,
        action="team.member_removed",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="team",
        resource_id=str(team_id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
        details={"member_id": str(user_id)},
    )
    await db.commit()
    return MessageResponse(message="Team member removed.")


@router.patch("/users/me/role")
async def block_self_role_change(
    auth: AuthContext = Depends(get_current_auth),
):
    """Explicitly reject any attempt at self role modification."""
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Users can never change their own role.",
    )
